#!/usr/bin/env node
/**
 * Zero-dependency Local Stdio MCP Bridge for Onleen B2B Compliance & Intelligence MCP.
 * Allows stdio-only MCP clients (`npx github:onleentech-wq/b2b-compliance-kyb-action`)
 * to talk seamlessly to the live Streamable-HTTP MCP edge endpoint while injecting
 * `RAPIDAPI_KEY` and `APIFY_TOKEN` from local environment variables.
 */
import readline from 'node:readline';

const MCP_ENDPOINT =
  process.env.ONLEEN_MCP_URL || 'https://onleen-b2b-mcp.onleen-api-0edcb5.workers.dev/mcp';

const rl = readline.createInterface({
  input: process.stdin,
  crlfDelay: Infinity,
});

rl.on('line', async (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;

  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    process.stdout.write(
      JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }) + '\n'
    );
    return;
  }

  const headers = {
    'Content-Type': 'application/json',
    Accept: 'application/json',
  };
  if (process.env.RAPIDAPI_KEY) headers['X-RapidAPI-Key'] = process.env.RAPIDAPI_KEY.trim();
  if (process.env.APIFY_TOKEN) headers['X-Apify-Token'] = process.env.APIFY_TOKEN.trim();

  try {
    const res = await fetch(MCP_ENDPOINT, {
      method: 'POST',
      headers,
      body: JSON.stringify(parsed),
    });
    if (res.status === 202 || res.status === 204) return;
    const text = await res.text();
    if (text.trim()) {
      process.stdout.write(text.trim() + '\n');
    }
  } catch (err) {
    if (parsed && parsed.id !== undefined) {
      process.stdout.write(
        JSON.stringify({
          jsonrpc: '2.0',
          id: parsed.id,
          error: { code: -32603, message: `Remote MCP bridge error: ${err.message}` },
        }) + '\n'
      );
    }
  }
});
