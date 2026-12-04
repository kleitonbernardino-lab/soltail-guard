#!/usr/bin/env node
/**
 * Zero-dependency MCP Stdio-to-HTTP Bridge for Claude Desktop, Cursor, Antigravity & ElizaOS.
 * Reads newline-delimited JSON-RPC 2.0 from stdin and forwards to SolTail Guard POST /api/mcp.
 */

import * as readline from "node:readline";

const TARGET_URL = (process.env.SOLTAIL_MCP_URL || "https://soltail-guard.vercel.app/api/mcp").trim();

const rl = readline.createInterface({
  input: process.stdin,
  crlfDelay: Infinity,
});

rl.on("line", async (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  try {
    const res = await fetch(TARGET_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: trimmed,
    });
    const text = await res.text();
    process.stdout.write(`${text}\n`);
  } catch (err) {
    const fallback = JSON.stringify({
      jsonrpc: "2.0",
      id: null,
      error: { code: -32000, message: `MCP bridge error: ${String(err)}` },
    });
    process.stdout.write(`${fallback}\n`);
  }
});
