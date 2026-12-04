# SolTail Guard `v2.1.0`

**Polyglot Deterministic Solana Long-Tail Token Forensics (`Python + Go + TypeScript`), Token-2022 2nd-Hop BPF Audit, RFC 8785 JCS + Ed25519 Cross-Runtime Receipts, 15 Interconnected APIs & MCP v2 AI Agent**

> **[Data by Coingecko API](https://www.coingecko.com/en/api)** · **[On-chain data provided by GeckoTerminal](https://www.geckoterminal.com)** · **Solana Mainnet RPC (`jsonParsed`)** · **Jupiter Quote API v1**
>
> **Live Production App:** [https://soltail-guard.vercel.app](https://soltail-guard.vercel.app) · **MCP Server:** `POST https://soltail-guard.vercel.app/api/mcp` · **License:** MIT

---

## Why SolTail Guard `v2.0.0` Exists

Most Solana token scanners reduce complex long-tail risks to a black-box `WATCH / AVOID` score or trust a single market aggregator blindly. During live Solana Mainnet verification, we proved why that fails:

- For **PYUSD** (`2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo`), public aggregator `/info` metadata omits active `mint_authority` and `freeze_authority` flags, while direct Solana RPC `getAccountInfo(jsonParsed, finalized)` proves **both are active** alongside **8 Token-2022 extensions** (`permanentDelegate`, `transferFeeConfig`, `confidentialTransferMint`, `transferHook`, `mintCloseAuthority`, etc.).
- Yet flagging PYUSD as a "rug pull" is equally wrong: those controls belong to a **NYDFS-regulated fiat-backed stablecoin issuer (Paxos)**, whereas the exact same controls on an anonymous long-tail token are an acute technical risk.
- Furthermore, **0% of standard scanners** perform a **2nd-hop `BPFLoaderUpgradeable`** check (`TransferHook -> programId -> ProgramData -> upgradeAuthority`) or cryptographically prove deterministic replay offline.

**SolTail Guard `v2.0.0`** solves this with a strict **4-Layer Verifiable Forensics Architecture**:

1. **Layer 1 — Hardened Ingestion & Immutable `InputSnapshot` + `CoverageLedger`:** Freezes CoinGecko Onchain, Solana Mainnet RPC (`jsonParsed`, 2nd-hop `BPFLoaderUpgradeable`, Squads v4 Vault PDA governance), and Jupiter Quote v1 (`$500 / $2,500 / $10,000` executable sell clips) with explicit per-source data quality status (`OK`, `DEGRADED`, `UNAVAILABLE`, `NOT_APPLICABLE`).
2. **Layer 2 — Pure Deterministic Rules Engine (`policy.v1.yaml` + `exclusion_registry.v1.json`):** Zero network I/O, zero wall-clock dependency, zero LLM calls. Enforces **4 strict states** (`OBSERVED_RISK`, `NO_SIGNAL_IN_WINDOW`, `INSUFFICIENT_DATA`, `NOT_EVALUATED`), the invariant **Never SAFE on incomplete data**, **Technical Posture** (`CUSTODIAL`, `HALTABLE`, `MUTABLE`, `OPACO`, `BENIGN`) cleanly separated from **Regulated Issuer Context**, and a versioned holder exclusion registry separating Burn, AMM vaults, **Jupiter Lock** (non-cancelable) vs. **Streamflow** (`Revocable Lock`), and CEX wallets (with an explicit Sybil lower-bound caveat).
3. **Layer 3 — Cryptographic Provenance & Offline Replay:** Canonicalizes every input, policy, registry, and deterministic output using **RFC 8785 (JCS)**, chains **5 `SHA-256` digests**, signs with **Ed25519 (RFC 8032)**, and provides an optional **Solana Memo Program (`MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`)** anchor committing **ONLY the opaque 32-byte SHA-256 hash** (zero CoinGecko data on-chain).
4. **Layer 4 — Two-Layer Stability Contract (`Claim Verifier`) & Interfaces:** Deterministically parses every number, percentage, USD figure, `rule_id`, and 4-state verdict in any narrative against the finalized JSON; rejects any hallucination or forbidden unprovable accusation and falls back to the verified template (**0% numeric/state hallucination**).

---

## 30-Second Offline Judge Verification (Zero API Keys Needed)

Any judge can verify **100% bit-for-bit determinism** and **Ed25519 cryptographic receipts** across all bundled real Solana Mainnet snapshots in under 30 seconds — with **zero API keys and zero network calls**:

```bash
git clone https://github.com/kleitonbernardino-lab/soltail-guard.git
cd soltail-guard
pip install -e ".[dev]"

# 1. Run full deterministic test suite (verifies all bundled mainnet snapshots + tamper tests + Claim Verifier)
pytest -v -W error

# 2. Replay the real frozen PYUSD Token-2022 snapshot 100% offline
soltail-guard replay --snapshot snapshots/pyusd_regulated_t22.json
```

Or open the live web app at **[https://soltail-guard.vercel.app](https://soltail-guard.vercel.app)** → click **Tab 2 (`30s Judge Offline Replay`)** → click **Replay & Verify** on any frozen mainnet snapshot!

---

## How CoinGecko API is Used

SolTail Guard integrates **CoinGecko API** and **GeckoTerminal Onchain API** as the canonical market, liquidity, discovery, and holder-metadata engine, with automatic Pro/Analyst (`pro-api.coingecko.com` + `x-cg-pro-api-key`), Demo (`api.coingecko.com` + `x-cg-demo-api-key`), and public GeckoTerminal routing:

| CoinGecko Endpoint | Purpose in SolTail Guard `v2.0.0` | Guardrails & Compliance |
|---|---|---|
| `/simple/price?ids=solana` | Live SOL macro benchmark (24h change & volume) for relative-move beta attribution | 60s cache + WSOL onchain fallback |
| `/networks/solana/tokens/{mint}?include=top_pools&include_composition=true` | Spot price, FDV, reserve depth, `quote_token_liquidity_usd`, `launchpad_details` | Preserves `market_cap_usd: null` (never silently substituted with FDV) |
| `/networks/solana/tokens/{mint}/info` | `gt_score`, `gt_score_details`, `gt_verified`, holder count & distribution | Cross-checked against Solana RPC `jsonParsed` (`AUTH-03`) |
| `/networks/solana/tokens/{mint}/top_holders` | Analyst+ top 40 holders with `wallet_tag` (CEX/AMM exclusion registry) | Gracefully degrades to `UNAVAILABLE` without Analyst key |
| `/networks/solana/tokens/{mint}/pools` | Top DEX pools, reserves, buy/sell counts, cross-DEX price dispersion | Drives DEX-architecture rules (`CLMM`, `DLMM`, `PumpSwap`, `CPMM`) |
| `/networks/solana/pools/{pool}/ohlcv/hour` | 24h hourly candles for realized volatility, max drawdown, VWAP & SVG chart | Graceful `INSUFFICIENT_DATA` on newly launched pools |
| `/networks/solana/pools/{pool}/trades` | Sampled `anomalous` trade ratio & unique wallets | Strictly descriptive telemetry (never accuses "wash trading") |
| `/networks/solana/pools/{pool}/liquidity_events` | LP add/remove stream | **Strictly gated** to `pumpswap` & `meteora-damm-v2` only (zero HTTP `400`s) |
| `/pools/megafilter` & `/networks/solana/trending_pools` | Long-tail discovery (`good_gt_score`, `rwa_stock`, trending pools) | Zero retry on `400/403/404` to protect RPM quota |
| `/networks/solana/tokens/multi/{mints}` | Batch pricing of up to 30 SPL/Token-2022 mints in DAO treasury audits | Single call per wallet audit |

**CoinGecko Licensing & Attribution Compliance:**
- Every screen, API payload, CLI memo, and report includes clickable attribution to **[Data by Coingecko API](https://www.coingecko.com/en/api)** and **[On-chain data provided by GeckoTerminal](https://www.geckoterminal.com)**.
- **Zero CoinGecko data is ever written on-chain:** the optional Solana Memo anchor payload emits **only** the opaque 32-byte `SHA-256` receipt hash (`soltail:v2:<sha256>`).

---

## How Solana is Used

- **Direct `getAccountInfo(jsonParsed, commitment="finalized")`:** Distinguishes classic SPL (`TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`) from **Token-2022 (`TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`)** and parses all live extensions (`permanentDelegate`, `transferFeeConfig` with 2-epoch `olderTransferFee`/`newerTransferFee` tracking, `mintCloseAuthority`, `confidentialTransferMint`, `transferHook`, `defaultAccountState`, `pausable`, `nonTransferable`, `metadataPointer`, `tokenMetadata`).
- **2nd-Hop `BPFLoaderUpgradeable` Audit:** When a `TransferHook` extension references a `programId`, SolTail Guard performs a 2nd-hop RPC lookup (`programId` → `ProgramData` account → `upgradeAuthority`) and derives/checks the canonical `ExtraAccountMetaList` PDA (`find_program_address` off-curve Ed25519) to detect mutable/upgradeable hook bytecode.
- **Squads v4 Multisig vs. EOA Classification:** Inspects active authority owners against **`SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf`** (Squads v4) vs. System Program EOA.
- **Jupiter Quote API v1 (`maxAccounts=64`):** Simulates real executable sell routes for **`$500`**, **`$2,500`**, and **`$10,000`** clips into USDC (or WSOL for USDC) to measure actual exit `priceImpactPct` and `no_route` traps.
- **Agave 4.5 Resilience:** Dual-source holder pipeline (`CoinGecko /top_holders` + `/info` + optional indexed `SOLANA_RPC_URL` fallback) ensures continuity if native Agave RPC nodes deprecate `getTokenLargestAccounts` while keeping `getAccountInfo(jsonParsed)` intact.
- **SPL + Token-2022 DAO Treasury Audit:** Queries SOL + both SPL and Token-2022 accounts for any Solana wallet or Squads vault.
- **Optional Solana Memo Anchor:** Produces a ready-to-sign instruction payload for `MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr` containing only the 32-byte `SHA-256` receipt digest.

---

## Polyglot Architecture Advantage (Right Language for Every Layer)

SolTail Guard `v2.1.0` uses **3 compiled/runtime languages + zero-bundle Web UI**, where each language provides a concrete technical advantage verified in CI:

| Language / Layer | Path | Concrete Technical Advantage |
|---|---|---|
| **Python 3.12** | `src/soltail_guard/`, `api/index.py` | Pure deterministic Layer 2 rules engine (`policy.v1.yaml` + `exclusion_registry.v1.json`), RFC 8785 JCS + Ed25519 issuer, Claim Verifier, MCP HTTP server, CLI & 2s Vercel Serverless deploy. |
| **Go 1.22+** *(Zero Dependencies)* | `verifier-go/` (`soltail-verify-go`) | Independent compiled **cross-runtime verifier** (`crypto/ed25519`, `crypto/sha256`, RFC 8785 JCS) that independently re-verifies all 25 Python-emitted snapshots in `<40ms` — eliminating single-implementation bias. |
| **TypeScript (ES2023 / Node 22+)** | `sdk/ts/` (`@soltail-guard/sdk`) | Native strict-typed SDK for Solana Agent Kit / ElizaOS, client-side **Solana Memo 32B instruction builder** (Phantom/Backpack safe, zero private keys on server), CoinGecko WebSocket G5 (`OnchainPoolStats`) frame builder, and **MCP Stdio Bridge** for Claude Desktop & Cursor. |
| **HTML5 / CSS3 / ES2023 + SVG** | `api/index.py` | Zero-build 4-block institutional UI with native SVG OHLCV/VWAP candlesticks and 30-second offline judge replay. |

```bash
# Independent Go cross-runtime verification of all 25 Python-emitted snapshots (<40ms)
cd verifier-go && go test -v ./... && go run . -dir ../snapshots

# TypeScript SDK, Solana Memo 32B Builder & CoinGecko WebSocket G5 tests
cd sdk/ts && node --test ./test/sdk.test.mjs
```

---

## API, CLI & MCP JSON-RPC 2.0 `v2`

### CLI Usage
```bash
# Live 4-layer audit saving frozen snapshot + Ed25519 receipt
soltail-guard audit PYUSD --save-snapshot pyusd.json --save-receipt pyusd.receipt.json

# 100% offline deterministic replay (zero API keys)
soltail-guard replay --snapshot pyusd.json

# Offline Ed25519 + 5 SHA-256 digest verification
soltail-guard verify-receipt --receipt pyusd.receipt.json --snapshot pyusd.json

# Compare two tokens or audit a Solana wallet / Squads treasury
soltail-guard compare PYUSD JUP
soltail-guard treasury vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg
```

### HTTP Endpoints & MCP `v2` (`POST /api/mcp`)
- `GET /` — 4-Block Institutional Forensic Web UI + 30s Judge Offline Replay Vault
- `GET /api/health` | `GET /api/tools` | `GET /api/snapshots` | `GET /api/trending`
- `POST /api/audit` | `POST /api/replay` | `POST /api/verify` | `POST /api/verify-claim`
- `POST /api/compare` | `POST /api/treasury` | `POST /api/agent` | `POST /api/mcp`
- **6 Native MCP Tools:** `forensic_audit_mint`, `replay_snapshot`, `verify_receipt`, `scan_longtail_megafilter`, `compare_solana_tokens`, `audit_solana_treasury`.

---

## Configuration (`.env.example`)

Copy `.env.example` to `.env` for local live runs (never commit secrets):
- `COINGECKO_PRO_API_KEY` *(optional)* — CoinGecko Analyst/Pro key (`500 RPM`, unlocks `/top_holders` & `/liquidity_events`)
- `COINGECKO_DEMO_API_KEY` *(optional)* — CoinGecko Demo key
- `SOLANA_RPC_URL` *(optional)* — Indexed Solana Mainnet RPC (e.g., Helius/Triton)
- `SOLTAIL_SIGNING_SEED_HEX` *(optional)* — 32-byte hex seed for persistent Ed25519 receipt signing

---

## Built Since December 1, 2026

All code, policy YAML, exclusion registry, RFC 8785 JCS serializer, Ed25519 receipt verifier, 2nd-hop BPF inspector, Claim Verifier, 4-block UI, MCP v2 server, and frozen Solana Mainnet snapshot vault in this repository were engineered from scratch for the **Superteam × CoinGecko Long Tail Hackathon** (Dec 2026).

---

*Disclaimer: SolTail Guard provides technical due-diligence telemetry and deterministic on-chain verification only. It is not financial, legal, or investment advice.*
