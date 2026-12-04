import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import {
  SOLANA_MEMO_PROGRAM_ID,
  buildCoinGeckoG5PoolSubscribeFrame,
  buildSolanaMemoAnchorInstruction,
} from "../src/client.ts";

test("Solana Memo 32B Anchor Builder enforces CoinGecko zero-data-onchain compliance", () => {
  const snapPath = path.resolve(import.meta.dirname, "../../../snapshots/pyusd_regulated_t22.json");
  const bundle = JSON.parse(fs.readFileSync(snapPath, "utf8"));
  const ix = buildSolanaMemoAnchorInstruction(
    bundle.receipt,
    "7Yq4111111111111111111111111111111111111vFtA",
  );
  assert.equal(ix.programId, SOLANA_MEMO_PROGRAM_ID);
  assert.equal(ix.coingeckoDataOnchain, false);
  assert.equal(ix.dataUtf8, `soltail:v2:${bundle.receipt.receipt_hash}`);
  assert.equal(ix.dataBytes.byteLength, ix.dataUtf8.length);
  assert.equal(ix.keys[0].isSigner, true);
  assert.equal(ix.keys[0].isWritable, false);
});

test("Solana Memo Builder rejects invalid hash or license-violating payload", () => {
  assert.throws(() =>
    buildSolanaMemoAnchorInstruction(
      { receipt_hash: "not-a-sha256", solana_memo_anchor: { coingecko_data_onchain: false } },
      "7Yq4111111111111111111111111111111111111vFtA",
    ),
  );
});

test("CoinGecko WebSocket G5 OnchainPoolStats frame builder produces valid ActionCable payload", () => {
  const frame = JSON.parse(
    buildCoinGeckoG5PoolSubscribeFrame("solana", "Czfq3xZZDmsdGdUyrNLtRhGc47cXcZtLG4crryfu44zE"),
  );
  assert.equal(frame.command, "subscribe");
  const id = JSON.parse(frame.identifier);
  assert.equal(id.channel, "OnchainPoolStats");
  assert.equal(id.network, "solana");
});
