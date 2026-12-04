# SolTail Guard `v1.0.0`

**Institutional Solana Long-Tail Token Forensics, DAO Treasury Guard & Native MCP AI Agent**

> **Data by CoinGecko API** · Onchain SPL Security & Balances via Solana Mainnet RPC · Native MCP JSON-RPC 2.0 (`/api/mcp`) · Zero Hardcoded Secrets · MIT License

- **Live Institutional Terminal:** https://soltail-guard.vercel.app
- **Native MCP Server Endpoint:** `POST https://soltail-guard.vercel.app/api/mcp` (`initialize`, `tools/list`, `tools/call`)
- **2-Minute Technical Demo Video (1080p):** [`docs/video/soltail_guard_demo_2min.mp4`](docs/video/soltail_guard_demo_2min.mp4)

## What Makes SolTail Guard Different?
Built for the **Long Tail: AI Agents with CoinGecko Data** Solana hackathon track, SolTail Guard eliminates LLM numerical hallucination by combining **four live CoinGecko API & Solana Mainnet RPC capabilities** inside one auto-booting terminal, CLI, and native **Model Context Protocol (MCP)** server:

1. **Token Forensics & 24h OHLCV Candlestick Engine (`POST /api/inspect`):**
   - Pulls live `SOL` macro benchmark (`/simple/price`), Solana SPL token depth & top DEX pools (`/networks/solana/tokens/{mint}`), and **24h hourly OHLCV candles** (`/pools/{pool}/ohlcv/hour`) to compute realized volatility, max intraday drawdown, VWAP, `Liquidity/FDV`, `24h Vol/Liquidity` turnover anomalies, and **Why Did It Move?** relative alpha vs. `SOL`.
   - Audits **Solana Mainnet SPL Mint Authority & Freeze Authority** directly via `getAccountInfo(jsonParsed)` plus Top-1 / Top-5 / Top-20 holder concentration & HHI via `getTokenLargestAccounts`.
   - Emits a verifiable **`SHA-256` provenance receipt** and full 5-step tool execution trace with per-step latency.
2. **Head-to-Head Solana Token Comparator (`POST /api/compare`):**
   - Side-by-side deterministic risk, liquidity depth, volatility, and Mint/Freeze audit across any two Solana SPL tokens.
3. **Solana Wallet / Squads DAO Treasury Risk Agent (`POST /api/treasury`):**
   - Queries `getBalance` + `getTokenAccountsByOwner` directly on Solana Mainnet, batch-prices all SPL holdings via CoinGecko Onchain `/tokens/multi/{mints}`, flags single-asset and thin long-tail (`<$1M` DEX depth) exit risk, and outputs deterministic rebalance guidance.
4. **Autonomous Natural-Language Console (`POST /api/agent`) & Native MCP Server (`POST /api/mcp`):**
   - Routes natural-language queries (*"Compare JUP vs BONK"*, *"Why did WIF move?"*, *"Audit Solana treasury wallet ..."*, *"Scan trending Solana long-tail"*) to grounded tools, and speaks **MCP JSON-RPC 2.0** out of the box for Claude Desktop, Cursor, Antigravity, and LangGraph.

## Quickstart

```bash
pip install -e ".[dev]"
pytest -v -W error

python -m soltail_guard inspect JUP
python -m soltail_guard compare JUP BONK
python -m soltail_guard treasury vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg
python -m soltail_guard ask "Compare JUP vs BONK"
python -m soltail_guard trending --limit 8
```

## Security & Attribution
- Optional `COINGECKO_PRO_API_KEY`, `COINGECKO_DEMO_API_KEY` / `COINGECKO_API_KEY`, and `SOLANA_RPC_URL` are read strictly from environment variables and never exposed in responses, memos, or logs.
- **Data by CoinGecko API** · Released under the [MIT License](LICENSE).
