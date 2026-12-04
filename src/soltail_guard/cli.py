"""CLI entrypoint for SolTail Guard v1.0.0."""

from __future__ import annotations

import argparse
import json
import sys

from soltail_guard.agent import TOOL_SCHEMAS, SolTailAgent


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="soltail-guard",
        description="Deterministic Solana long-tail forensics, treasury & MCP agent (Data by CoinGecko API).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_ins = sub.add_parser("inspect", help="Inspect a Solana SPL token mint or symbol.")
    p_ins.add_argument("mint", help="Solana SPL mint address or symbol (e.g. JUP, BONK, WIF).")
    p_ins.add_argument("--no-rpc", action="store_true", help="Skip Solana Mainnet RPC lookups.")
    p_ins.add_argument("--json", action="store_true", help="Emit full JSON report.")

    p_cmp = sub.add_parser("compare", help="Compare two Solana SPL tokens side-by-side.")
    p_cmp.add_argument("mint_a")
    p_cmp.add_argument("mint_b")

    p_tr = sub.add_parser("treasury", help="Audit a Solana wallet or Squads multisig treasury.")
    p_tr.add_argument("wallet", help="Base58 Solana wallet address.")

    p_ask = sub.add_parser("ask", help="Run a natural-language query through the autonomous planner.")
    p_ask.add_argument("prompt", help="Natural-language query (e.g. 'Compare JUP vs BONK').")

    p_td = sub.add_parser("trending", help="Scan currently trending long-tail Solana DEX pools.")
    p_td.add_argument("--limit", type=int, default=8)

    sub.add_parser("tools", help="Print MCP / AI Agent JSON tool schemas.")

    args = parser.parse_args(argv)
    agent = SolTailAgent()

    if args.command == "tools":
        print(json.dumps({"tools": TOOL_SCHEMAS}, indent=2))
        return 0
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
