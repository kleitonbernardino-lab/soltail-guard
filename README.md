# SolTail Guard

**Deterministic Solana Long-Tail Token Due-Diligence & Risk-Forensics AI Agent**

> **Data by CoinGecko API** · Onchain Holder Concentration via Solana Mainnet JSON-RPC · Pure Python `>=3.11` · Zero Hardcoded Secrets · MIT License

SolTail Guard is a grounded AI agent toolset, CLI, and serverless API built for the **Long Tail: AI Agents with CoinGecko Data** Solana hackathon track. Every number in its due-diligence memos is computed deterministically from live CoinGecko API responses and Solana Mainnet RPC state — with a verifiable `SHA-256` provenance receipt attached to every report.

## Why SolTail Guard?
Long-tail Solana tokens suffer from thin liquidity, inflated FDVs, concentrated holder wallets, and cross-DEX price dispersion. Generic LLM wrappers hallucinate market numbers or miss onchain ownership concentration. SolTail Guard solves this by combining:

1. **CoinGecko Market & Solana Onchain DEX API (`Data by CoinGecko API`):**
   - Live `SOL` benchmark (`/simple/price?ids=solana`) for **relative alpha vs. Solana beta** (*"Why Did It Move?"* attribution).
   - Solana SPL token market telemetry (`/networks/solana/tokens/{mint}`), top DEX pools (`/tokens/{mint}/pools`), and live long-tail trending scanner (`/networks/solana/trending_pools`).
2. **Solana Mainnet JSON-RPC Verification (`getTokenSupply` + `getTokenLargestAccounts`):**
   - Computes real onchain **Top-1 / Top-5 / Top-20 holder concentration (%)** and **Herfindahl–Hirschman Index (HHI)** directly from SPL token accounts.
3. **Deterministic Risk-Forensics Engine & Agent Tool Schemas:**
   - Computes `Liquidity / FDV`, `24h Volume / Liquidity` turnover (wash-trade / event-spike detector), cross-DEX price dispersion, buy/sell orderflow share, and a transparent `0–100` risk score with audit flags and a `SHA-256` receipt.
   - Exposes standard JSON function-calling schemas (`/api/tools` and `soltail-guard tools`) so any autonomous agent (Gemini, OpenAI, MCP) can invoke grounded Solana due-diligence tools without hallucinating numbers.

## Security & API Key Hygiene
- **Zero hardcoded keys:** Optional `COINGECKO_PRO_API_KEY`, `COINGECKO_DEMO_API_KEY` / `COINGECKO_API_KEY`, and `SOLANA_RPC_URL` are read exclusively from environment variables and are **never** serialized into API responses, receipts, or logs.
- Works out of the box against public endpoints and upgrades seamlessly when an Analyst/Pro CoinGecko key is set in the environment.

## Quickstart

```bash
pip install -e ".[dev]"
pytest -v -W error

# Inspect any Solana SPL mint or known symbol (JUP, BONK, WIF, RAY, PYTH, ORCA)
python -m soltail_guard inspect JUP
python -m soltail_guard inspect DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263 --json

# Scan trending long-tail Solana pools
python -m soltail_guard trending --limit 8

# Export AI Agent tool-calling schemas
python -m soltail_guard tools
```

## API Endpoints (Vercel Serverless Ready)
- `GET /` — Interactive Solana Long-Tail Forensics dashboard (`Data by CoinGecko API` prominently attributed).
- `GET /api/health` — Service health and supported canonical Solana aliases.
- `GET /api/tools` — Function-calling tool schemas for AI agents.
- `POST /api/inspect` — Live due-diligence report + Markdown memo + SHA-256 provenance receipt (`{"mint_or_symbol": "JUP", "include_solana_rpc": true}`).
- `GET /api/trending?limit=8` — Live scan of trending Solana long-tail DEX pools.

## Attribution & License
- **Data by CoinGecko API**
- Released under the [MIT License](LICENSE).
