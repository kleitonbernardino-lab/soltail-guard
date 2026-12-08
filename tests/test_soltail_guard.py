"""Comprehensive deterministic, cryptographic, adversarial, and 25-snapshot replay test suite for SolTail Guard v2.0.0."""

from __future__ import annotations

from contextlib import contextmanager
import copy
import io
import json
from pathlib import Path
import sys
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))


@contextmanager
def _assert_raises(exc_type: type[BaseException]):
    try:
        yield
    except exc_type:
        return
    raise AssertionError(f"Expected {exc_type.__name__} to be raised.")

from api.index import create_app
from soltail_guard.agent import TOOL_SCHEMAS, SolTailAgent
from soltail_guard.clients import (
    BPF_LOADER_UPGRADEABLE_ID,
    KNOWN_SOLANA_MINTS,
    MEMO_PROGRAM_ID,
    TOKEN_2022_PROGRAM_ID,
    CoinGeckoClient,
    base58_decode,
    base58_encode,
    find_program_address,
    resolve_solana_mint,
)
from soltail_guard.jcs import canonicalize_jcs
from soltail_guard.receipts import build_memo_anchor_payload, issue_receipt, verify_receipt
from soltail_guard.rules_engine import (
    STATE_INSUFFICIENT_DATA,
    STATE_NO_SIGNAL,
    STATE_NOT_EVALUATED,
    STATE_OBSERVED_RISK,
    evaluate_snapshot,
    load_exclusion_registry,
    load_policy,
)
from soltail_guard.snapshots import COVERAGE_OK, COVERAGE_UNAVAILABLE, CoverageLedger, build_input_snapshot
from soltail_guard.verifier import render_deterministic_summary, verify_narrative_claims

SNAPSHOTS_DIR = ROOT / "snapshots"


def _wsgi_call(app, method: str, path: str, body: dict[str, Any] | None = None, qs: str = "") -> tuple[int, dict[str, Any]]:
    raw = json.dumps(body).encode("utf-8") if body is not None else b""
    captured: dict[str, Any] = {}

    def start_response(status: str, headers: list[tuple[str, str]]):
        captured["status"] = int(status.split()[0])
        captured["headers"] = dict(headers)

    environ = {
        "REQUEST_METHOD": method,
        "PATH_INFO": path,
        "QUERY_STRING": qs,
        "CONTENT_LENGTH": str(len(raw)),
        "wsgi.input": io.BytesIO(raw),
    }
    chunks = app(environ, start_response)
    payload_bytes = b"".join(chunks)
    if captured["headers"].get("Content-Type", "").startswith("application/json"):
        return captured["status"], json.loads(payload_bytes.decode("utf-8"))
    return captured["status"], {"html": payload_bytes.decode("utf-8")}


# ------------------------------------------------------------------
# 1. RFC 8785 (JCS) Canonicalization & Solana PDA Derivation
# ------------------------------------------------------------------
def test_rfc8785_jcs_vectors_and_nan_rejection() -> None:
    # RFC 8785 key ordering + number normalization
    obj = {"b": -0.0, "a": 1.0, "c": [True, False, None, 1e21], "\u20ac": "Euro"}
    assert canonicalize_jcs(obj) == '{"a":1,"b":0,"c":[true,false,null,1e+21],"\u20ac":"Euro"}'

    # UTF-16 code-unit sorting check (RFC 8785 section 3.2.3)
    utf16_obj = {"\uE000": 1, "\U0001D11E": 2}
    # U+1D11E encodes as surrogate pair D834 DD1E < E000 in UTF-16
    assert canonicalize_jcs(utf16_obj).startswith('{"\U0001D11E":2,')

    with _assert_raises(ValueError):
        canonicalize_jcs({"bad": float("nan")})
    with _assert_raises(ValueError):
        canonicalize_jcs({"bad": float("inf")})


def test_base58_and_pda_derivation() -> None:
    pyusd = KNOWN_SOLANA_MINTS["PYUSD"]
    raw = base58_decode(pyusd)
    assert len(raw) == 32
    assert base58_encode(raw) == pyusd
    pda, bump = find_program_address([b"extra-account-metas", raw], TOKEN_2022_PROGRAM_ID)
    assert 0 <= bump <= 255
    assert len(base58_decode(pda)) == 32


# ------------------------------------------------------------------
# 2. Layer 1 Guardrails (DEX-gated liquidity_events, mint resolution)
# ------------------------------------------------------------------
def test_liquidity_events_strictly_gated_no_http_400() -> None:
    cg = CoinGeckoClient()
    for unsupported_dex in ("raydium", "raydium-clmm", "orca", "meteora-dlmm"):
        res = cg.fetch_pool_liquidity_events("dummyPool111111111111111111111111111111111", unsupported_dex)
        assert res["supported"] is False
        assert res["available"] is False
        assert res["reason"] == "dex_not_supported_by_liquidity_events"

    assert resolve_solana_mint("PYUSD") == KNOWN_SOLANA_MINTS["PYUSD"]
    with _assert_raises(ValueError):
        resolve_solana_mint("not-a-valid-solana-mint!")


# ------------------------------------------------------------------
# 3. Layer 2 Pure Determinism, Token-2022 2nd-Hop BPF & Never-SAFE Invariant
# ------------------------------------------------------------------
def _make_synthetic_snapshot(
    *,
    mint: str = "FakeMint11111111111111111111111111111111111",
    upgradeable_hook: bool = False,
    incomplete_liq: bool = False,
    confidential: bool = False,
    with_top_holders_exclusion: bool = False,
) -> dict[str, Any]:
    cov = CoverageLedger()
    cov.add(domain="liquidity", source="coingecko", status=COVERAGE_UNAVAILABLE if incomplete_liq else COVERAGE_OK)
    cov.add(domain="token_program", source="solana_rpc", status=COVERAGE_OK)

    t22_exts = ["metadataPointer", "tokenMetadata"]
    if upgradeable_hook:
        t22_exts.append("transferHook")
    if confidential:
        t22_exts.append("confidentialTransferMint")

    top_holders_cg: dict[str, Any] = {"available": False, "holders": []}
    if with_top_holders_exclusion:
        top_holders_cg = {
            "available": True,
            "holders": [
                {"address": "pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA", "label": "PumpSwap AMM", "wallet_tag": "amm", "percentage": 40.0},
                {"address": "LocpQgucEQHbqNABEYvBvwoxCPsSbG91A1QaQhQQqjn", "label": "Jupiter Lock", "wallet_tag": "", "percentage": 20.0},
                {"address": "strmRqUCoQUgGUan5YhzUZa6KqdzwX5L6FpUxfmKg5m", "label": "Streamflow", "wallet_tag": "", "percentage": 10.0},
                {"address": "BinanceHot111111111111111111111111111111111", "label": "Binance Hot", "wallet_tag": "Binance CEX", "percentage": 15.0},
                {"address": "Whale11111111111111111111111111111111111111", "label": "", "wallet_tag": "", "percentage": 8.0},
            ],
        }

    return build_input_snapshot(
        mint=mint,
        captured_at_utc="2026-12-03T22:00:00+00:00",
        sol_benchmark={"sol_price_usd": 150.0, "sol_24h_change_pct": 1.2},
        token_data={
            "mint": mint,
            "name": "Test Token",
            "symbol": "TEST",
            "decimals": 6,
            "price_usd": 1.0,
            "fdv_usd": 10_000_000.0,
            "market_cap_usd": None,  # Must stay null!
            "total_reserve_usd": None if incomplete_liq else 600_000.0,
            "volume_24h_usd": 120_000.0,
        },
        token_info={"gt_score": 82.0, "gt_verified": False, "holders_count": 5000, "holders_distribution_pct": {"top_10": 85.0}},
        pools=[] if incomplete_liq else [{"pool_address": "Pool111111111111111111111111111111111111111", "dex": "pumpswap", "reserve_usd": 600_000.0, "volume_24h_usd": 120_000.0, "price_change_24h_pct": 2.0, "buys_24h": 50, "sells_24h": 40}],
        ohlcv_candles=[{"ts": 1, "open": 1.0, "high": 1.05, "low": 0.98, "close": 1.02, "volume": 1000.0}, {"ts": 2, "open": 1.02, "high": 1.04, "low": 0.99, "close": 1.01, "volume": 1200.0}],
        pool_trades={"available": True, "trades_count": 20, "unique_traders": 15, "anomalous_ratio_pct": 0.0},
        liquidity_events={"available": False, "supported": False, "dex": "raydium", "reason": "dex_not_supported_by_liquidity_events"},
        top_holders_cg=top_holders_cg,
        mint_inspection={
            "slot": 380000000,
            "owner_program": TOKEN_2022_PROGRAM_ID,
            "token_standard": "TOKEN_2022",
            "is_token_2022": True,
            "mint_authority": None,
            "freeze_authority": None,
            "mint_authority_revoked": True,
            "freeze_authority_revoked": True,
            "decimals": 6,
            "extensions_list": t22_exts,
            "token_2022": {
                "extensions": t22_exts,
                "permanent_delegate": None,
                "mint_close_authority": None,
                "default_account_state": None,
                "pausable_present": False,
                "confidential_transfer_present": confidential,
                "transfer_fee": {"present": False},
                "transfer_hook": (
                    {
                        "present": True,
                        "program_id": "HookProg11111111111111111111111111111111111",
                        "loader_owner": BPF_LOADER_UPGRADEABLE_ID,
                        "program_data_address": "ProgData11111111111111111111111111111111111",
                        "upgrade_authority": "UpgrAuth11111111111111111111111111111111111",
                        "is_upgradeable": True,
                        "extra_account_metas_initialized": True,
                    }
                    if upgradeable_hook
                    else {"present": False}
                ),
            },
            "authority_governance": {},
        },
        solana_holders_rpc={},
        jupiter_exit_quotes=(
            {"available": False, "reason": "no_route", "tiers": []}
            if incomplete_liq
            else {
                "available": True,
                "output_symbol": "USDC",
                "tiers": [
                    {"size_usd": 500, "status": "OK", "no_route": False, "price_impact_pct": 0.12, "out_amount_ui": 499.4, "amm_labels": ["PumpSwap"]},
                    {"size_usd": 2500, "status": "OK", "no_route": False, "price_impact_pct": 0.45, "out_amount_ui": 2488.7, "amm_labels": ["PumpSwap"]},
                    {"size_usd": 10000, "status": "OK", "no_route": False, "price_impact_pct": 1.80, "out_amount_ui": 9820.0, "amm_labels": ["PumpSwap"]},
                ],
            }
        ),
        coverage=cov,
    )


def test_second_hop_bpf_upgradeable_transfer_hook_detected() -> None:
    snap = _make_synthetic_snapshot(upgradeable_hook=True)
    asm = evaluate_snapshot(snap)
    rule_map = {r["rule_id"]: r for r in asm["rules"]}
    assert "T22-02" in rule_map
    assert rule_map["T22-02"]["state"] == STATE_OBSERVED_RISK
    assert rule_map["T22-02"]["severity"] == "HIGH"
    assert "UPGRADEABLE_BPF_PROGRAM" in rule_map["T22-02"]["metric"]
    assert "MUTABLE" in asm["verdict"]["technical_posture"]
    assert asm["token"]["market_cap_usd"] is None


def test_never_safe_on_incomplete_data_and_confidential_opacity() -> None:
    snap_inc = _make_synthetic_snapshot(incomplete_liq=True)
    asm_inc = evaluate_snapshot(snap_inc)
    assert asm_inc["verdict"]["overall_state"] != STATE_NO_SIGNAL
    assert "liquidity" in asm_inc["verdict"]["incomplete_critical_domains"]
    assert "exit_quote" in asm_inc["verdict"]["incomplete_critical_domains"]

    snap_conf = _make_synthetic_snapshot(confidential=True)
    asm_conf = evaluate_snapshot(snap_conf)
    rule_map = {r["rule_id"]: r for r in asm_conf["rules"]}
    assert rule_map["HOLD-01"]["state"] == STATE_INSUFFICIENT_DATA
    assert "OPACO" in asm_conf["verdict"]["technical_posture"]


def test_exclusion_registry_separates_amm_jupiter_lock_streamflow_and_cex() -> None:
    snap = _make_synthetic_snapshot(with_top_holders_exclusion=True)
    asm = evaluate_snapshot(snap)
    hf = asm["holders_forensics"]
    assert hf["raw_top10_pct"] == 93.0
    assert hf["excluded_amm_burn_lock_pct"] == 60.0  # PumpSwap 40% + Jupiter Lock 20%
    assert hf["cex_combined_pct"] == 15.0  # Binance separated
    assert hf["revocable_lock_pct"] == 10.0  # Streamflow kept as Revocable Lock (not excluded!)
    assert hf["adjusted_top10_pct"] == 18.0  # Streamflow 10% + Whale 8%


# ------------------------------------------------------------------
# 4. Layer 3 Cryptographic Receipts: Ed25519 + Tamper Detection + Memo Compliance
# ------------------------------------------------------------------
def test_ed25519_receipt_verification_and_1byte_tamper_rejection() -> None:
    snap = _make_synthetic_snapshot(with_top_holders_exclusion=True)
    pol = load_policy()
    reg = load_exclusion_registry()
    asm1 = evaluate_snapshot(snap, policy=pol, registry=reg)
    asm2 = evaluate_snapshot(snap, policy=pol, registry=reg)
    assert canonicalize_jcs(asm1) == canonicalize_jcs(asm2)

    rec = issue_receipt(snapshot=snap, assessment=asm1, policy=pol, registry=reg)
    ver = verify_receipt(receipt=rec, snapshot=snap, policy=pol, registry=reg)
    assert ver["valid"] is True
    assert all(ver["checks"].values())

    # Memo compliance check: ONLY 32-byte hash, ZERO CoinGecko data on-chain
    memo = build_memo_anchor_payload(rec["receipt_hash"])
    assert memo["program_id"] == MEMO_PROGRAM_ID
    assert memo["coingecko_data_onchain"] is False
    assert memo["memo_utf8"] == f"soltail:v2:{rec['receipt_hash']}"

    # Adversarial 1-cent tamper test: must fail verification!
    tampered_snap = copy.deepcopy(snap)
    tampered_snap["token_data"]["price_usd"] = 1.01
    ver_tampered = verify_receipt(receipt=rec, snapshot=tampered_snap, policy=pol, registry=reg)
    assert ver_tampered["valid"] is False
    assert ver_tampered["checks"]["input_snapshot_hash_match"] is False


# ------------------------------------------------------------------
# 5. Layer 4 Adversarial Claim Verifier (0% Hallucination Contract)
# ------------------------------------------------------------------
def test_adversarial_claim_verifier_rejects_hallucinations_and_falls_back() -> None:
    snap = _make_synthetic_snapshot(incomplete_liq=True)
    asm = evaluate_snapshot(snap)
    rec = issue_receipt(snapshot=snap, assessment=asm)

    # 1. Grounded deterministic summary MUST pass
    grounded_md = render_deterministic_summary(asm, rec)
    res_ok = verify_narrative_claims(assessment=asm, candidate_narrative=grounded_md, receipt=rec)
    assert res_ok["verified"] is True
    assert res_ok["fallback_applied"] is False

    # 2. Adversarial hallucinations MUST be rejected
    bad_cases = [
        "This token is 100% SAFE and low risk.",
        "Top-10 concentration is 12.34% and price is $999.99.",
        "Rule FAKE-99 triggered wash trading confirmed.",
    ]
    for bad in bad_cases:
        res_bad = verify_narrative_claims(assessment=asm, candidate_narrative=bad, receipt=rec)
        assert res_bad["verified"] is False
        assert res_bad["fallback_applied"] is True
        assert res_bad["violations_count"] >= 1
        assert res_bad["final_narrative"] == grounded_md


# ------------------------------------------------------------------
# 6. Bundled Frozen Mainnet Snapshots Bit-for-Bit Offline Replay (CI Gate)
# ------------------------------------------------------------------
def test_all_bundled_mainnet_snapshots_replay_bit_for_bit_offline() -> None:
    manifest_path = SNAPSHOTS_DIR / "manifest.json"
    assert manifest_path.exists(), "snapshots/manifest.json must exist"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    snaps = manifest.get("snapshots") or []
    assert len(snaps) >= 20, f"Expected >=20 frozen mainnet snapshots, found {len(snaps)}"

    agent = SolTailAgent(snapshots_dir=SNAPSHOTS_DIR)
    archetypes_seen: set[str] = set()
    for entry in snaps:
        sid = entry["id"]
        res = agent.replay_snapshot(snapshot_id=sid)
        assert res["network_calls_made"] == 0
        assert res["bit_for_bit_match"] is True, f"Bit-for-bit mismatch on {sid}"
        assert res["verification"]["valid"] is True, f"Ed25519/hash verify failed on {sid}: {res['verification']['checks']}"
        assert res["claim_verification"]["verified"] is True, f"Claim Verifier failed on {sid}"
        archetypes_seen.add(entry["archetype"])

    # Verify PYUSD regulated Token-2022 anti-false-positive behavior specifically
    pyusd_res = agent.replay_snapshot(snapshot_id="pyusd_regulated_t22")
    pyusd_asm = pyusd_res["assessment"]
    assert pyusd_asm["token"]["token_standard"] == "TOKEN_2022"
    assert pyusd_asm["verdict"]["asset_context"]["classification"] == "REGULATED_ISSUER"
    assert "CUSTODIAL" in pyusd_asm["verdict"]["technical_posture"]
    assert "OPACO" in pyusd_asm["verdict"]["technical_posture"]
    pyusd_rules = {r["rule_id"]: r for r in pyusd_asm["rules"]}
    assert pyusd_rules["HOLD-01"]["state"] == STATE_INSUFFICIENT_DATA
    assert len(archetypes_seen) >= 3


# ------------------------------------------------------------------
# 7. WSGI API & MCP JSON-RPC 2.0 v2 Contract Tests
# ------------------------------------------------------------------
def test_wsgi_routes_and_mcp_v2_offline() -> None:
    agent = SolTailAgent(snapshots_dir=SNAPSHOTS_DIR)
    app = create_app(agent=agent)

    st, html = _wsgi_call(app, "GET", "/")
    assert st == 200
    assert "Data by CoinGecko API" in html["html"]
    assert "On-chain data provided by GeckoTerminal" in html["html"]

    st, health = _wsgi_call(app, "GET", "/api/health")
    assert st == 200
    assert health["version"] == "2.1.0"
    assert health["bundled_snapshots_count"] >= 20

    # Stealth / anti-recon check: internal matrix endpoint must NOT be publicly exposed
    st_mat, _ = _wsgi_call(app, "GET", "/api/matrix")
    assert st_mat == 404

    ws_spec = CoinGeckoClient.build_ws_g5_pool_stats_spec("Czfq3xZZDmsdGdUyrNLtRhGc47cXcZtLG4crryfu44zE")
    assert ws_spec["channel"] == "OnchainPoolStats"
    assert ws_spec["credit_cost_per_msg"] == 0.1

    st, snaps = _wsgi_call(app, "GET", "/api/snapshots")
    assert st == 200
    assert snaps["total_snapshots"] >= 20

    st, rep = _wsgi_call(app, "POST", "/api/replay", {"snapshot_id": "pyusd_regulated_t22"})
    assert st == 200
    assert rep["bit_for_bit_match"] is True
    assert rep["verification"]["valid"] is True

    st, ver = _wsgi_call(app, "POST", "/api/verify", {"snapshot_id": "pyusd_regulated_t22"})
    assert st == 200
    assert ver["valid"] is True

    # MCP JSON-RPC 2.0 v2
    st, init = _wsgi_call(app, "POST", "/api/mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert st == 200
    assert init["result"]["serverInfo"]["version"] == "2.0.0"

    st, lst = _wsgi_call(app, "POST", "/api/mcp", {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    assert st == 200
    assert len(lst["result"]["tools"]) == len(TOOL_SCHEMAS) == 6

    st, call = _wsgi_call(
        app,
        "POST",
        "/api/mcp",
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "replay_snapshot", "arguments": {"snapshot_id": "pyusd_regulated_t22"}}},
    )
    assert st == 200
    mcp_out = call["result"]["content"][0]["json"]
    assert mcp_out["bit_for_bit_match"] is True


if __name__ == "__main__":
    import inspect
    current_module = sys.modules[__name__]
    test_funcs = [
        obj for name, obj in inspect.getmembers(current_module, inspect.isfunction)
        if name.startswith("test_")
    ]
    print(f"Running {len(test_funcs)} deterministic SolTail Guard tests...")
    for func in test_funcs:
        func()
        print(f"  [PASS] {func.__name__}")
    print(f"All {len(test_funcs)} tests PASSED successfully.")
