import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';

import { mintAttestation } from '../src/oaw-core.js';
import { createOawMcpHandler, readOperatorConfig, OAW_MCP_TOOLS } from '../mcp/oaw-sva-mcp.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SERVER = path.join(ROOT, 'mcp', 'oaw-sva-mcp.mjs');
const TEST_SEED_HEX = '2'.repeat(64);
const TEST_KEY = mintAttestation({ empiricalData: { k: 1 }, confirmedByHuman: true, seedHex: TEST_SEED_HEX }).publicKeyHex;

// In-process client. `onServerRequest` answers requests the server sends (elicitation).
function client(env = {}, { capabilities = {}, onServerRequest = null } = {}) {
  let handle;
  let nextId = 1;
  const serverRequests = [];
  const send = (msg) => {
    serverRequests.push(msg);
    if (onServerRequest) {
      Promise.resolve(onServerRequest(msg)).then((result) => handle({ jsonrpc: '2.0', id: msg.id, result }));
    }
  };
  handle = createOawMcpHandler({ send, config: readOperatorConfig(env) });
  const call = (method, params) => handle({ jsonrpc: '2.0', id: nextId++, method, params });
  const ready = call('initialize', { protocolVersion: '2025-06-18', capabilities, clientInfo: { name: 'test', version: '1' } });
  const tool = async (name, args) => (await ready, call('tools/call', { name, arguments: args }));
  return { call, tool, ready, serverRequests };
}

async function mintedEnvelope() {
  const c = client({ SVA_OAW_SIGNING_SEED_HEX: TEST_SEED_HEX, SVA_OAW_MINT_PREAPPROVED: '1' });
  const r = await c.tool('oaw_mint_attestation', { actionName: 'oaw.test', empiricalData: { conformant: true } });
  return r.result.structuredContent;
}

test('MCP tool schemas leave trust and approval out of the caller\'s hands, with annotations', () => {
  const byName = Object.fromEntries(OAW_MCP_TOOLS.map((t) => [t.name, t]));
  assert.equal(OAW_MCP_TOOLS.length, 5);
  const mint = byName.oaw_mint_attestation.inputSchema.properties;
  assert.equal('confirmedByHuman' in mint, false);
  assert.equal('seedHex' in mint, false);
  assert.deepEqual(byName.oaw_mint_attestation.inputSchema.required, ['empiricalData']);
  const verify = byName.oaw_verify_receipt.inputSchema.properties;
  assert.equal('expectedPublicKeys' in verify, false);
  assert.equal('allowUnpinned' in verify, false);
  for (const t of OAW_MCP_TOOLS) {
    if (t.name === 'oaw_mint_attestation') {
      assert.equal(t.annotations.destructiveHint, true);
      assert.equal(t.annotations.readOnlyHint, false);
    } else {
      assert.equal(t.annotations.readOnlyHint, true, t.name);
    }
  }
});

test('initialize negotiates the protocol version', async () => {
  const c = client();
  const a = await c.call('initialize', { protocolVersion: '2024-11-05', capabilities: {} });
  assert.equal(a.result.protocolVersion, '2024-11-05');
  const b = await c.call('initialize', { protocolVersion: '1999-01-01', capabilities: {} });
  assert.equal(b.result.protocolVersion, '2025-06-18');
});

test('mint refuses caller-supplied approval or key, and refuses when the client cannot ask the human', async () => {
  const c = client({ SVA_OAW_SIGNING_SEED_HEX: TEST_SEED_HEX });
  const selfApproved = await c.tool('oaw_mint_attestation', { empiricalData: { a: 1 }, confirmedByHuman: true, seedHex: 'cd'.repeat(32) });
  assert.equal(selfApproved.result.isError, true);
  assert.match(selfApproved.result.content[0].text, /confirmedByHuman, seedHex/);
  const noAsk = await c.tool('oaw_mint_attestation', { empiricalData: { a: 1 } });
  assert.equal(noAsk.result.isError, true);
  assert.equal(noAsk.result.structuredContent.ok, false);
  assert.match(noAsk.result.content[0].text, /elicitation/);
  assert.equal(c.serverRequests.length, 0);
});

test('mint asks the human through elicitation and signs only on accept + confirm', async () => {
  const accept = client(
    { SVA_OAW_SIGNING_SEED_HEX: TEST_SEED_HEX },
    { capabilities: { elicitation: {} }, onServerRequest: () => ({ action: 'accept', content: { confirm: true } }) },
  );
  const r = await accept.tool('oaw_mint_attestation', { actionName: 'oaw.mcp.test', empiricalData: { conformant: true } });
  assert.equal(r.result.isError, false);
  assert.equal(r.result.structuredContent.ok, true);
  assert.equal(r.result.structuredContent.approval, 'human-elicitation');
  assert.equal(r.result.structuredContent.publicKeyHex, TEST_KEY);
  assert.equal(r.result.structuredContent.signingKeySource, 'operator-config');
  const ask = accept.serverRequests[0];
  assert.equal(ask.method, 'elicitation/create');
  assert.match(ask.params.message, /oaw\.mcp\.test/);
  assert.match(ask.params.message, /"conformant": true/);

  for (const answer of [{ action: 'decline' }, { action: 'cancel' }, { action: 'accept', content: { confirm: false } }]) {
    const c = client({}, { capabilities: { elicitation: {} }, onServerRequest: () => answer });
    const res = await c.tool('oaw_mint_attestation', { empiricalData: { a: 1 } });
    assert.equal(res.result.isError, true, JSON.stringify(answer));
    assert.match(res.result.content[0].text, /nothing was signed/);
  }

  const big = client({}, { capabilities: { elicitation: {} }, onServerRequest: () => ({ action: 'accept', content: { confirm: true } }) });
  const tooBig = await big.tool('oaw_mint_attestation', { empiricalData: { blob: 'x'.repeat(5000) } });
  assert.equal(tooBig.result.isError, true);
  assert.equal(big.serverRequests.length, 0);
});

test('mint goes ahead without elicitation only when the operator pre-approved it', async () => {
  const c = client({ SVA_OAW_MINT_PREAPPROVED: '1' });
  const r = await c.tool('oaw_mint_attestation', { empiricalData: { a: 1 } });
  assert.equal(r.result.structuredContent.ok, true);
  assert.equal(r.result.structuredContent.approval, 'operator-preapproved');
  assert.equal(r.result.structuredContent.signingKeySource, 'ephemeral');
});

test('verify takes trusted keys from the operator, never from the caller', async () => {
  const minted = await mintedEnvelope();
  const args = { opegEnvelope: minted.opegEnvelope, deliverableText: minted.deliverable };

  const none = await client().tool('oaw_verify_receipt', args);
  assert.equal(none.result.structuredContent.gate, 'integrity_only');
  assert.equal(none.result.structuredContent.trustSource, 'none');

  const pinned = await client({ SVA_OAW_TRUSTED_KEYS: ` 0x${TEST_KEY.toUpperCase()} , ${'ab'.repeat(32)}` }).tool('oaw_verify_receipt', args);
  assert.equal(pinned.result.structuredContent.gate, 'pass');
  assert.equal(pinned.result.structuredContent.trustSource, 'operator-config');
  assert.equal(pinned.result.structuredContent.trustedKeyCount, 2);

  const other = await client({ SVA_OAW_TRUSTED_KEYS: 'ab'.repeat(32) }).tool('oaw_verify_receipt', args);
  assert.equal(other.result.structuredContent.gate, 'blocked');

  for (const extra of [{ allowUnpinned: true }, { expectedPublicKeys: [TEST_KEY] }]) {
    const r = await client().tool('oaw_verify_receipt', { ...args, ...extra });
    assert.equal(r.result.isError, true);
    assert.match(r.result.content[0].text, /operator/);
  }

  const unpinned = await client({ SVA_OAW_ALLOW_UNPINNED: '1' }).tool('oaw_verify_receipt', args);
  assert.equal(unpinned.result.structuredContent.gate, 'pass');
  assert.equal(unpinned.result.structuredContent.trust, 'unpinned');
});

test('unknown tools are protocol errors; failing tools are isError results', async () => {
  const c = client();
  const unknown = await c.tool('nope', {});
  assert.equal(unknown.error.code, -32602);
  const bad = await c.tool('oaw_mint_attestation', { empiricalData: 'not an object' });
  assert.equal(bad.result.isError, true);
});

test('operator signing seed must be 64 hex characters', () => {
  assert.throws(() => readOperatorConfig({ SVA_OAW_SIGNING_SEED_HEX: 'abc' }), /64 hex/);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'oaw-seed-'));
  try {
    const f = path.join(dir, 'seed');
    fs.writeFileSync(f, TEST_SEED_HEX + '\n');
    assert.equal(readOperatorConfig({ SVA_OAW_SIGNING_SEED_FILE: f }).signingSeedHex, TEST_SEED_HEX);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// Live stdio: drives the real process, answering its elicitation request over the wire.
function stdioSession(entry, env) {
  const child = spawn(process.execPath, [entry], { stdio: ['pipe', 'pipe', 'pipe'], env: { ...process.env, ...env } });
  const waiters = new Map();
  const onRequest = [];
  let buf = '';
  child.stdout.on('data', (chunk) => {
    buf += chunk.toString('utf8');
    const lines = buf.split('\n');
    buf = lines.pop() || '';
    for (const line of lines) {
      if (!line.trim()) continue;
      const msg = JSON.parse(line);
      if (msg.method) onRequest.forEach((f) => f(msg));
      else waiters.get(msg.id)?.(msg);
    }
  });
  const write = (m) => child.stdin.write(JSON.stringify(m) + '\n');
  const request = (id, method, params) =>
    new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`timeout waiting for ${method}`)), 5000);
      waiters.set(id, (m) => { clearTimeout(timer); resolve(m); });
      write({ jsonrpc: '2.0', id, method, params });
    });
  return { child, write, request, onRequest };
}

test('Live stdio MCP roundtrip: validate manifest and mint with human approval over the wire', async () => {
  const s = stdioSession(SERVER, { SVA_OAW_SIGNING_SEED_HEX: TEST_SEED_HEX });
  s.onRequest.push((m) => {
    if (m.method === 'elicitation/create') s.write({ jsonrpc: '2.0', id: m.id, result: { action: 'accept', content: { confirm: true } } });
  });
  try {
    const init = await s.request(1, 'initialize', { protocolVersion: '2025-06-18', capabilities: { elicitation: {} }, clientInfo: { name: 'test', version: '1.0' } });
    assert.equal(init.result.serverInfo.name, 'sva-agentic-web');
    s.write({ jsonrpc: '2.0', method: 'notifications/initialized' });
    assert.equal((await s.request(2, 'tools/list')).result.tools.length, 5);
    assert.equal((await s.request(3, 'tools/call', { name: 'oaw_validate_manifest', arguments: {} })).result.structuredContent.ok, true);
    const mint = await s.request(4, 'tools/call', { name: 'oaw_mint_attestation', arguments: { actionName: 'oaw.mcp.test', empiricalData: { conformant: true } } });
    assert.equal(mint.result.structuredContent.ok, true);
    assert.equal(mint.result.structuredContent.publicKeyHex, TEST_KEY);
  } finally {
    s.child.kill();
  }
});

test('server starts when launched through a symlink, as the npm bin does', { skip: process.platform === 'win32' && 'symlinks need privileges on Windows' }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'oaw-bin-'));
  const link = path.join(dir, 'sva-oaw-mcp');
  fs.symlinkSync(SERVER, link);
  const s = stdioSession(link, {});
  try {
    const pong = await s.request(1, 'ping');
    assert.deepEqual(pong.result, {});
  } finally {
    s.child.kill();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
