/**
 * SolTail Guard v2.1.0 TypeScript Client & Solana Memo 32B Instruction Builder.
 * Ready for Solana Agent Kit, ElizaOS, Phantom/Backpack wallets, and MCP clients.
 */

import type {
  CryptographicReceipt,
  ForensicAuditResponse,
  McpJsonRpcResponse,
} from "./types.ts";

export const SOLANA_MEMO_PROGRAM_ID =
  "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr" as const;

export const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

export interface SolanaMemoInstructionSpec {
  programId: typeof SOLANA_MEMO_PROGRAM_ID;
  keys: Array<{ pubkey: string; isSigner: boolean; isWritable: boolean }>;
  dataUtf8: string;
  dataBytes: Uint8Array;
  coingeckoDataOnchain: false;
}

/**
 * Build a client-side Solana Memo instruction committing ONLY the opaque 32-byte SHA-256 receipt hash.
 * Strictly enforces CoinGecko API licensing: zero market/onchain data is ever written on-chain.
 */
export function buildSolanaMemoAnchorInstruction(
  receipt: Pick<CryptographicReceipt, "receipt_hash" | "solana_memo_anchor">,
  signerPubkey: string,
): SolanaMemoInstructionSpec {
  if (!SHA256_HEX_RE.test(receipt.receipt_hash)) {
    throw new Error("Invalid receipt_hash: expected 64-char lowercase SHA-256 hex.");
  }
  if (receipt.solana_memo_anchor && receipt.solana_memo_anchor.coingecko_data_onchain !== false) {
    throw new Error("CoinGecko license violation: coingecko_data_onchain must strictly be false.");
  }
  const dataUtf8 = `soltail:v2:${receipt.receipt_hash}`;
  const dataBytes = new TextEncoder().encode(dataUtf8);
  return {
    programId: SOLANA_MEMO_PROGRAM_ID,
    keys: [{ pubkey: signerPubkey, isSigner: true, isWritable: false }],
    dataUtf8,
    dataBytes,
    coingeckoDataOnchain: false,
  };
}

/**
 * Build a validated CoinGecko WebSocket G5 (OnchainPoolStats) subscription frame (0.1 credit/msg).
 */
export function buildCoinGeckoG5PoolSubscribeFrame(
  network: string,
  poolAddress: string,
): string {
  return JSON.stringify({
    command: "subscribe",
    identifier: JSON.stringify({
      channel: "OnchainPoolStats",
      network,
      pool_address: poolAddress,
    }),
  });
}

export class SolTailGuardClient {
  private readonly baseUrl: string;

  constructor(baseUrl = "https://soltail-guard.vercel.app") {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
  }

  async auditMint(
    mintOrSymbol: string,
    opts: { includeSolanaRpc?: boolean; includeJupiter?: boolean } = {},
  ): Promise<ForensicAuditResponse> {
    const res = await fetch(`${this.baseUrl}/api/audit`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mint_or_symbol: mintOrSymbol,
        include_solana_rpc: opts.includeSolanaRpc ?? true,
        include_jupiter: opts.includeJupiter ?? true,
      }),
    });
    if (!res.ok) {
      throw new Error(`SolTail Guard /api/audit failed: HTTP ${res.status}`);
    }
    return (await res.json()) as ForensicAuditResponse;
  }

  async replayOfflineSnapshot(snapshotId: string): Promise<Record<string, unknown>> {
    const res = await fetch(`${this.baseUrl}/api/replay`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ snapshot_id: snapshotId }),
    });
    if (!res.ok) {
      throw new Error(`SolTail Guard /api/replay failed: HTTP ${res.status}`);
    }
    return (await res.json()) as Record<string, unknown>;
  }

  async callMcp<T = unknown>(
    method: "initialize" | "tools/list" | "tools/call",
    params: Record<string, unknown> = {},
    id: string | number = 1,
  ): Promise<McpJsonRpcResponse<T>> {
    const res = await fetch(`${this.baseUrl}/api/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
    });
    if (!res.ok) {
      throw new Error(`SolTail Guard /api/mcp failed: HTTP ${res.status}`);
    }
    return (await res.json()) as McpJsonRpcResponse<T>;
  }
}
