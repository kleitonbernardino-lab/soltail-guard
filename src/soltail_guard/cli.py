"""CLI entrypoint for SolTail Guard."""

from __future__ import annotations

import argparse
import json
import sys

from soltail_guard.agent import TOOL_SCHEMAS, SolTailAgent


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="soltail-guard",
        description="Deterministic Solana long-tail due-diligence agent (Data by CoinGecko API).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_ins = sub.add_parser("inspect", help="Inspect a Solana SPL token mint or symbol.")
    p_ins.add_argument("mint", help="Solana SPL mint address or symbol (e.g. JUP, BONK, WIF).")
    p_ins.add_argument("--no-rpc", action="store_true", help="Skip Solana Mainnet RPC holder lookup.")
    p_ins.add_argument("--json", action="store_true", help="Emit full JSON report instead of Markdown memo.")

    p_cmp = sub.add_parser("compare", help="Compare two Solana SPL tokens side-by-side.")
    p_cmp.add_argument("mint_a")
    p_cmp.add_argument("mint_b")

    p_tr = sub.add_parser("trending", help="Scan currently trending long-tail Solana DEX pools.")
    p_tr.add_argument("--limit", type=int, default=8)

    sub.add_parser("tools", help="Print JSON tool-calling schemas for AI agent integration.")

    args = parser.parse_args(argv)
    agent = SolTailAgent()

    if args.command == "tools":
        print(json.dumps({"tools": TOOL_SCHEMAS}, indent=2))
        return 0
    if args.command == "inspect":
        rep = agent.inspect_solana_token(args.mint, include_solana_rpc=not args.no_rpc)
        if args.json:
            print(json.dumps(rep, indent=2))
        else:
            print(rep["memo_markdown"])
        return 0
    if args.command == "compare":
        print(json.dumps(agent.compare_solana_tokens(args.mint_a, args.mint_b), indent=2))
        return 0
    if args.command == "trending":
        print(json.dumps(agent.scan_solana_trending_long_tail(limit=args.limit), indent=2))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
