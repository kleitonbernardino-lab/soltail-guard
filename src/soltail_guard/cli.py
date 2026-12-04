"""CLI entrypoint for SolTail Guard v2.0.0 (audit, replay, verify-receipt, compare, treasury, tools)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from soltail_guard.agent import TOOL_SCHEMAS, SolTailAgent


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="soltail-guard",
        description="SolTail Guard v2.0.0 — Deterministic Solana Token Forensics & Verifiable Receipts (Data by CoinGecko API).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_aud = sub.add_parser("audit", help="Run full 4-layer forensic audit with RFC 8785 JCS + Ed25519 receipt.")
    p_aud.add_argument("mint", help="Solana SPL/Token-2022 mint address or symbol (PYUSD, JUP, BONK, WIF...).")
    p_aud.add_argument("--no-rpc", action="store_true", help="Skip Solana Mainnet RPC lookups.")
    p_aud.add_argument("--no-jupiter", action="store_true", help="Skip Jupiter Quote exit simulation.")
    p_aud.add_argument("--save-snapshot", type=str, default="", help="Write frozen InputSnapshot + receipt JSON to path.")
    p_aud.add_argument("--save-receipt", type=str, default="", help="Write standalone Ed25519 receipt JSON to path.")
    p_aud.add_argument("--json", action="store_true", help="Emit full JSON audit payload.")

    p_rep = sub.add_parser("replay", help="Replay a frozen InputSnapshot 100% offline (zero API keys).")
    p_rep.add_argument("--snapshot", required=True, help="Path to snapshot JSON file or bundled snapshot ID.")
    p_rep.add_argument("--json", action="store_true", help="Emit full JSON replay payload.")

    p_ver = sub.add_parser("verify-receipt", help="Verify an Ed25519 + JCS receipt against a frozen InputSnapshot offline.")
    p_ver.add_argument("--receipt", required=True, help="Path to receipt JSON file.")
    p_ver.add_argument("--snapshot", required=True, help="Path to snapshot JSON file.")

    p_ins = sub.add_parser("inspect", help="Legacy-compatible inspection command.")
    p_ins.add_argument("mint")
    p_ins.add_argument("--no-rpc", action="store_true")
    p_ins.add_argument("--json", action="store_true")

    p_cmp = sub.add_parser("compare", help="Compare two Solana tokens side-by-side.")
    p_cmp.add_argument("mint_a")
    p_cmp.add_argument("mint_b")

    p_tr = sub.add_parser("treasury", help="Audit a Solana wallet or Squads multisig treasury.")
    p_tr.add_argument("wallet")

    p_ask = sub.add_parser("ask", help="Run a natural-language query through the deterministic planner.")
    p_ask.add_argument("prompt")

    p_td = sub.add_parser("trending", help="Scan active long-tail Solana DEX pools.")
    p_td.add_argument("--limit", type=int, default=8)

    sub.add_parser("tools", help="Print MCP JSON-RPC 2.0 tool schemas.")

    args = parser.parse_args(argv)
    agent = SolTailAgent()

    if args.command == "tools":
        print(json.dumps({"tools": TOOL_SCHEMAS}, indent=2))
        return 0

    if args.command == "audit":
        res = agent.forensic_audit_mint(
            args.mint,
            include_solana_rpc=not args.no_rpc,
            include_jupiter=not args.no_jupiter,
        )
        if args.save_snapshot:
            out_path = Path(args.save_snapshot)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(
                json.dumps({"snapshot": res["snapshot"], "receipt": res["receipt"]}, indent=2),
                encoding="utf-8",
            )
        if args.save_receipt:
            rec_path = Path(args.save_receipt)
            rec_path.parent.mkdir(parents=True, exist_ok=True)
            rec_path.write_text(json.dumps(res["receipt"], indent=2), encoding="utf-8")
        print(json.dumps(res, indent=2) if args.json else res["memo_markdown"])
        return 0

    if args.command == "replay":
        snap_path = Path(args.snapshot)
        if snap_path.exists():
            raw = json.loads(snap_path.read_text(encoding="utf-8"))
            snap_obj = raw.get("snapshot", raw)
            exp_rec = raw.get("receipt")
            res = agent.replay_snapshot(snapshot=snap_obj, expected_receipt=exp_rec)
        else:
            res = agent.replay_snapshot(snapshot_id=args.snapshot)
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(res["memo_markdown"])
            print(f"\n[OFFLINE REPLAY] deterministic_output_hash={res['replayed_deterministic_output_hash']}")
            print(f"[OFFLINE REPLAY] bit_for_bit_match={res['bit_for_bit_match']}")
            if res.get("verification"):
                print(f"[OFFLINE REPLAY] ed25519_and_hashes_valid={res['verification']['valid']}")
        return 0 if res.get("bit_for_bit_match") else 1

    if args.command == "verify-receipt":
        rec = json.loads(Path(args.receipt).read_text(encoding="utf-8"))
        snap_raw = json.loads(Path(args.snapshot).read_text(encoding="utf-8"))
        snap = snap_raw.get("snapshot", snap_raw)
        ver = agent.verify_receipt_offline(receipt=rec, snapshot=snap)
        print(json.dumps(ver, indent=2))
        return 0 if ver["valid"] else 1

    if args.command == "inspect":
        rep = agent.inspect_solana_token(args.mint, include_solana_rpc=not args.no_rpc)
        print(json.dumps(rep, indent=2) if args.json else rep["memo_markdown"])
        return 0

    if args.command == "compare":
        print(json.dumps(agent.compare_solana_tokens(args.mint_a, args.mint_b), indent=2))
        return 0

    if args.command == "treasury":
        print(json.dumps(agent.audit_solana_treasury(args.wallet), indent=2))
        return 0

    if args.command == "ask":
        print(json.dumps(agent.run_agent_query(args.prompt), indent=2))
        return 0

    if args.command == "trending":
        print(json.dumps(agent.scan_solana_trending_long_tail(limit=args.limit), indent=2))
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
