# SolTail Guard `v2.1.2`

[![CI](https://github.com/kleitonbernardino-lab/soltail-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/kleitonbernardino-lab/soltail-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Deterministic Solana Long-Tail Token Forensics, Verifiable Cross-Runtime Receipts (`Python + Go + TypeScript`), and MCP AI Agent**

> **[Data by Coingecko API](https://www.coingecko.com/en/api)** · **[On-chain data provided by GeckoTerminal](https://www.geckoterminal.com)** · **Solana Mainnet RPC** · **Jupiter Quote API**
>
> **Live App:** [https://soltail-guard.vercel.app](https://soltail-guard.vercel.app) · **MCP Endpoint:** `POST https://soltail-guard.vercel.app/api/mcp` · **License:** MIT

---

## Overview

**SolTail Guard** is a deterministic Solana long-tail due-diligence AI agent built for reproducible risk auditing rather than opaque scores:

- **Deterministic 4-State Assessment:** Every audit classifies evidence into `OBSERVED_RISK`, `NO_SIGNAL_IN_WINDOW`, `INSUFFICIENT_DATA`, or `NOT_EVALUATED`, surfacing incomplete coverage transparently and separating technical token posture (`CUSTODIAL`, `HALTABLE`, `MUTABLE`, `OPACO`, `BENIGN`) from regulated issuer context (e.g., PYUSD / Paxos).
- **Verifiable Cryptographic Receipts (`RFC 8785 JCS + Ed25519`):** Inputs, policies, exclusion registries, and deterministic outputs are canonicalized, hashed (`SHA-256`), and signed (`Ed25519`), enabling 100% offline bit-for-bit replay.
- **Cross-Runtime Verification (`Python + Go + TypeScript`):** Python drives the deterministic rules engine, CLI, serverless API, and MCP server; a zero-dependency Go binary (`verifier-go/`) independently re-verifies all 25 bundled mainnet snapshots in `<40ms` (in-memory Go benchmark on standard 6-core x86_64 host, `go test -v ./...`); a zero-dependency TypeScript SDK (`sdk/ts/`) provides typed agent integration, MCP stdio bridging, and client-side Solana Memo anchoring.
- **Claim Verifier:** Deterministically validates numeric figures, rule IDs, and coverage invariants against finalized JSON before surfacing summaries.

---

## 30-Second Offline Judge Verification (Zero API Keys Needed)

Prerequisites: Python ≥ 3.11, Go ≥ 1.22, Node ≥ 22.

```bash
git clone https://github.com/kleitonbernardino-lab/soltail-guard.git
cd soltail-guard
pip install -e ".[dev]"

# 1. Python deterministic test suite (all 25 bundled mainnet snapshots + tamper & verifier tests)
python -m pytest -v -W error

# 2. Offline CLI replay on real frozen PYUSD Token-2022 snapshot
soltail-guard replay --snapshot snapshots/pyusd_regulated_t22.json

# 3. Independent Go cross-runtime cryptographic verification (<40ms in-memory Go benchmark on x86_64 host)
cd verifier-go && go test -v ./... && cd ..

# 4. TypeScript SDK & Solana Memo compliance tests
cd sdk/ts && node --test ./test/sdk.test.mjs
```

Or open **[https://soltail-guard.vercel.app](https://soltail-guard.vercel.app)** → **Tab 2 (`Offline Replay Vault`)** → click **Replay & Verify** on any of the 25 frozen Solana Mainnet snapshots.

---

## How CoinGecko API is Used

SolTail Guard uses **CoinGecko API** and **GeckoTerminal Onchain API** across market benchmarking, Solana token & pool telemetry, 24h hourly OHLCV, trade-flow samples, holder metadata/distribution, DEX-scoped liquidity events, long-tail pool discovery, and multi-token treasury pricing, with automatic Pro/Analyst, Demo, and public routing.

- Clickable **[Data by Coingecko API](https://www.coingecko.com/en/api)** and **[On-chain data provided by GeckoTerminal](https://www.geckoterminal.com)** attributions appear across all UI screens, reports, and API payloads.
- **Zero CoinGecko data is written on-chain:** optional Solana Memo anchoring commits only the opaque 32-byte `SHA-256` receipt hash.

---

## How Solana is Used

- **Mainnet RPC (`getAccountInfo`, `finalized`):** Audits SPL and Token-2022 mints, active extensions, program mutability, authority governance (including Squads v4 vaults), and SPL/Token-2022 DAO treasury holdings.
- **Jupiter Quote API:** Simulates executable sell depth across `$500`, `$2,500`, and `$10,000` clips.
- **Solana Memo Program (`MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`):** Optional client-side anchoring of the 32-byte receipt digest via `@soltail-guard/sdk`.

---

## Configuration (`.env.example`)

Copy `.env.example` to `.env` for local live runs (never commit keys):
- `COINGECKO_PRO_API_KEY` *(optional)* — CoinGecko Analyst/Pro key
- `COINGECKO_DEMO_API_KEY` *(optional)* — CoinGecko Demo key
- `SOLANA_RPC_URL` *(optional)* — Custom/indexed Solana Mainnet RPC
- `SOLTAIL_SIGNING_SEED_HEX` *(optional)* — 32-byte hex seed for persistent Ed25519 signing

## Screenshots

### 1. Deterministic 4-State Forensic Audit & Regulated Context (PYUSD)
![SolTail Guard Forensic Audit Overview](docs/screenshots/01_soltail_overview.png)

### 2. Offline Replay Vault (25 Frozen Solana Mainnet Snapshots)
![SolTail Guard Offline Replay Vault](docs/screenshots/02_soltail_replay_vault.png)

### 3. Natural-Language Agent Console, Adversarial Claim Verifier & MCP JSON-RPC 2.0
![SolTail Guard Agent Console and MCP](docs/screenshots/03_soltail_agent_mcp.png)

---

## Built Since December 1, 2026

Engineered from scratch for the **Superteam x CoinGecko Long Tail Hackathon** (Dec 2026):
- Layer 1/2 deterministic Solana SPL & Token-2022 audit engine (`src/soltail_guard/`) with versioned exclusion registry, Jupiter Quote depth probes, and 4-state safety taxonomy.
- Layer 3 cross-runtime `RFC 8785 JCS + SHA-256 + Ed25519` verifiable receipts across Python, Go (`verifier-go/`), and TypeScript (`sdk/ts/`) with 25 frozen Solana Mainnet snapshots.
- Layer 4 Claim Verifier rejecting ungrounded numbers/claims, live MCP endpoint (`POST /api/mcp`), and Vercel UI (`https://soltail-guard.vercel.app`).

*Disclaimer: Technical due-diligence telemetry only. Not financial, legal, or investment advice.*

## License

MIT License. See [LICENSE](LICENSE) for details.
