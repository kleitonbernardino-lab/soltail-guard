/**
 * Strict TypeScript domain contracts for SolTail Guard v2.1.0.
 * Zero external dependencies — compatible with Node 22+, Bun, Deno, and browser wallets.
 */

export type ForensicRuleState =
  | "OBSERVED_RISK"
  | "NO_SIGNAL_IN_WINDOW"
  | "INSUFFICIENT_DATA"
  | "NOT_EVALUATED";

export type TechnicalPostureTag =
  | "CUSTODIAL"
  | "HALTABLE"
  | "MUTABLE"
  | "OPACO"
  | "BENIGN";

export interface SolanaMemoAnchorPayload {
  program_id: "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";
  memo_utf8: string;
  hash_bytes_len: 32;
  coingecko_data_onchain: false;
  compliance_note: string;
}

export interface CryptographicReceipt {
  schema_version: string;
  canonicalization: "RFC8785-JCS";
  hash_algorithm: "SHA-256";
  mint: string;
  input_snapshot_hash: string;
  policy_digest: string;
  registry_digest: string;
  deterministic_output_hash: string;
  prev_receipt_hash: string | null;
  receipt_hash: string;
  signature: {
    algorithm: "Ed25519";
    rfc: "RFC8032";
    key_origin: string;
    public_key_hex: string;
    signature_hex: string;
  };
  solana_memo_anchor: SolanaMemoAnchorPayload;
}

export interface ForensicAuditResponse {
  schema_version: string;
  attribution: string;
  geckoterminal_attribution: string;
  assessment: {
    token: {
      mint: string;
      symbol: string;
      name: string;
      token_standard: string;
      price_usd: number | null;
      fdv_usd: number | null;
      market_cap_usd: number | null;
    };
    verdict: {
      overall_state: ForensicRuleState;
      overall_label: string;
      technical_posture: TechnicalPostureTag[];
      incomplete_critical_domains: string[];
    };
  };
  receipt: CryptographicReceipt;
  claim_verification: {
    verified: boolean;
    status: string;
    fallback_applied: boolean;
    violations_count: number;
  };
}

export interface McpJsonRpcResponse<T = unknown> {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: T;
  error?: { code: number; message: string };
}
