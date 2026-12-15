#!/usr/bin/env node
// Zero-dependency stdio JSON-RPC 2.0 MCP Server for SVA Open Agentic Web Node.
//
// Trust decisions belong to the operator and the human, never to the model calling a tool:
// - Which signing keys count as trusted, and whether unpinned receipts may pass, come from the
//   operator's environment (SVA_OAW_TRUSTED_KEYS, SVA_OAW_ALLOW_UNPINNED).
// - Minting an irreversible attestation needs the human's approval through MCP elicitation, or
//   an explicit operator pre-approval (SVA_OAW_MINT_PREAPPROVED=1). The signing key comes from
//   the operator (SVA_OAW_SIGNING_SEED_HEX or SVA_OAW_SIGNING_SEED_FILE), never from tool arguments.

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import readline from 'node:readline';
import {
  auditAgentClaim,
  mintAttestation,
  sealPeerPayload,
  validateOpenAgenticSite,
  verifyAgentReceipt,
} from '../src/oaw-core.js';

const DOCS_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'docs');

export const OAW_MCP_SERVER_INFO = {
  name: 'sva-agentic-web',
  version: '1.0.0',
};

// Newest first. The server answers with the client's version when it supports it, else the newest.
export const OAW_MCP_PROTOCOL_VERSIONS = ['2025-06-18', '2025-03-26', '2024-11-05'];

// Largest approval prompt shown to the human. Data that does not fit is refused, not cut short,
// so the human never approves something they could not see.
const MAX_APPROVAL_DATA_CHARS = 4000;
const DEFAULT_APPROVAL_TIMEOUT_MS = 10 * 60 * 1000;

const READ_ONLY = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };

export const OAW_MCP_TOOLS = [
  {
    name: 'oaw_validate_manifest',
    description: 'Validate the hosted Open Agentic Web MVP Profile 0.3 bundle (agent-manifest.json, network graph, links.json, .well-known/agent-card.json).',
    inputSchema: { type: 'object', properties: {} },
    annotations: { title: 'Validate OAW manifest', ...READ_ONLY },
  },
  {
    name: 'oaw_seal_peer_payload',
    description: 'Seal credentials/PII across chunk boundaries, strip Unicode stego carriers, and wrap peer text inside <untrusted>.',
    inputSchema: {
      type: 'object',
      required: ['text'],
      properties: {
        source: { type: 'string' },
        text: { type: 'string' },
        chunkSize: { type: 'integer' },
      },
    },
    annotations: { title: 'Seal peer payload', ...READ_ONLY },
  },
  {
    name: 'oaw_verify_receipt',
    description:
      'Verify an OPEG/1 S4_COMMIT envelope carrying an SVA-ER/1 or IETF AER-1 v0.4 receipt fail-closed. ' +
      'Trusted signing keys are set by the server operator, not by the caller: pass needs a receipt signed by one of them; ' +
      'otherwise an intact receipt is integrity_only. The result says where trust came from (trustSource).',
    inputSchema: {
      type: 'object',
      required: ['opegEnvelope'],
      additionalProperties: false,
      properties: {
        opegEnvelope: { type: 'object' },
        deliverableText: { type: 'string' },
      },
    },
    annotations: { title: 'Verify agent receipt', ...READ_ONLY },
  },
  {
    name: 'oaw_audit_agent_claim',
    description: 'Audit an agent-generated summary against source evidence using SVA-JEV/1 (verbatim >=12-char quotes + new_terms scan).',
    inputSchema: {
      type: 'object',
      required: ['sourceText', 'draftText'],
      properties: {
        sourceText: { type: 'string' },
        draftText: { type: 'string' },
        quotes: { type: 'array', items: { type: 'object' } },
      },
    },
    annotations: { title: 'Audit agent claim', ...READ_ONLY },
  },
  {
    name: 'oaw_mint_attestation',
    description:
      'Mint an Ed25519 + RFC 6962 Merkle SVA-ER/1 attestation for an irreversible agent action. ' +
      'The server asks the human to approve the exact action and data first (MCP elicitation); it refuses when the human ' +
      'declines or the client cannot ask. The signing key is set by the server operator.',
    inputSchema: {
      type: 'object',
      required: ['empiricalData'],
      additionalProperties: false,
      properties: {
        actionName: { type: 'string' },
        empiricalData: { type: 'object' },
      },
    },
    annotations: { title: 'Mint signed attestation', readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false },
  },
];

const KNOWN_TOOLS = new Set(OAW_MCP_TOOLS.map((t) => t.name));

/** Read operator trust settings from the environment. Throws on a malformed signing seed. */
export function readOperatorConfig(env = process.env) {
  const trustedKeys = String(env.SVA_OAW_TRUSTED_KEYS || '')
    .split(/[\s,]+/)
    .map((k) => k.trim().replace(/^0x/i, '').toLowerCase())
    .filter(Boolean);

  let signingSeedHex = null;
  if (env.SVA_OAW_SIGNING_SEED_HEX) signingSeedHex = String(env.SVA_OAW_SIGNING_SEED_HEX).trim();
  else if (env.SVA_OAW_SIGNING_SEED_FILE) signingSeedHex = fs.readFileSync(env.SVA_OAW_SIGNING_SEED_FILE, 'utf8').trim();
  if (signingSeedHex !== null) {
    signingSeedHex = signingSeedHex.replace(/^0x/i, '').toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(signingSeedHex)) {
      throw new Error('SVA_OAW_SIGNING_SEED_HEX / SVA_OAW_SIGNING_SEED_FILE must hold a 32-byte seed as 64 hex characters');
    }
  }

  const timeout = Number(env.SVA_OAW_APPROVAL_TIMEOUT_MS);

  return {
    trustedKeys,
    allowUnpinned: env.SVA_OAW_ALLOW_UNPINNED === '1',
    mintPreapproved: env.SVA_OAW_MINT_PREAPPROVED === '1',
    // No operator key: one random key for the life of this process, so receipts from one session share a signer.
    signingSeedHex: signingSeedHex || crypto.randomBytes(32).toString('hex'),
    signingKeySource: signingSeedHex ? 'operator-config' : 'ephemeral',
    approvalTimeoutMs: timeout > 0 ? timeout : DEFAULT_APPROVAL_TIMEOUT_MS,
  };
}

class ToolRefusal extends Error {}

function unexpectedKeys(args, allowed) {
  return Object.keys(args).filter((k) => !allowed.includes(k));
}

/**
 * Create the request handler. `send` writes a JSON-RPC message to the client (used for elicitation
 * requests). The returned function is async and resolves to the response to write, or null.
 */
export function createOawMcpHandler({ send = () => {}, env = process.env, config = readOperatorConfig(env) } = {}) {
  let clientCapabilities = {};
  let nextServerRequestId = 1;
  const pending = new Map();

  function requestFromClient(method, params, timeoutMs) {
    const id = `oaw-${nextServerRequestId++}`;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new ToolRefusal('No answer from the human in time; nothing was signed.'));
      }, timeoutMs);
      pending.set(id, {
        resolve: (v) => { clearTimeout(timer); resolve(v); },
        reject: (e) => { clearTimeout(timer); reject(e); },
      });
      send({ jsonrpc: '2.0', id, method, params });
    });
  }

  async function approveMint(actionName, empiricalData) {
    if (clientCapabilities?.elicitation) {
      const dataJson = JSON.stringify(empiricalData, null, 2);
      if (dataJson.length > MAX_APPROVAL_DATA_CHARS) {
        throw new ToolRefusal(`empiricalData is too large to show for approval (${dataJson.length} > ${MAX_APPROVAL_DATA_CHARS} characters); nothing was signed.`);
      }
      const keyNote = config.signingKeySource === 'operator-config' ? "the operator's signing key" : 'a one-off key for this session';
      let result;
      try {
        result = await requestFromClient(
          'elicitation/create',
          {
            message:
              `An agent asks to sign an irreversible attestation with ${keyNote}.\n\n` +
              `Action: ${actionName}\nData:\n${dataJson}\n\nSign it?`,
            requestedSchema: {
              type: 'object',
              properties: {
                confirm: { type: 'boolean', title: 'Sign this attestation', description: 'Tick to approve signing the action and data shown.' },
              },
              required: ['confirm'],
            },
          },
          config.approvalTimeoutMs,
        );
      } catch (e) {
        if (e instanceof ToolRefusal) throw e;
        throw new ToolRefusal(`The approval request failed (${e?.message || e}); nothing was signed.`);
      }
      if (result?.action === 'accept' && result?.content?.confirm === true) return 'human-elicitation';
      throw new ToolRefusal(`The human did not approve (${result?.action || 'no answer'}); nothing was signed.`);
    }
    if (config.mintPreapproved) return 'operator-preapproved';
    throw new ToolRefusal(
      'This client cannot ask the human to approve (no elicitation capability), and the operator has not pre-approved minting ' +
        '(SVA_OAW_MINT_PREAPPROVED=1). Nothing was signed.',
    );
  }

  async function runTool(name, args) {
    switch (name) {
      case 'oaw_validate_manifest':
        return validateOpenAgenticSite(DOCS_DIR);
      case 'oaw_seal_peer_payload':
        return sealPeerPayload(args);
      case 'oaw_verify_receipt': {
        const extra = unexpectedKeys(args, ['opegEnvelope', 'deliverableText']);
        if (extra.length) {
          throw new ToolRefusal(`Unsupported argument(s): ${extra.join(', ')}. Trusted keys and unpinned mode are set by the server operator, not by the caller.`);
        }
        const res = verifyAgentReceipt({
          opegEnvelope: args.opegEnvelope,
          deliverableText: args.deliverableText ?? null,
          expectedPublicKeys: config.trustedKeys.length ? config.trustedKeys : null,
          allowUnpinned: config.allowUnpinned,
        });
        return {
          ...res,
          trustSource: config.trustedKeys.length ? 'operator-config' : 'none',
          trustedKeyCount: config.trustedKeys.length,
          unpinnedAllowedByOperator: config.allowUnpinned,
        };
      }
      case 'oaw_audit_agent_claim':
        return auditAgentClaim(args);
      case 'oaw_mint_attestation': {
        const extra = unexpectedKeys(args, ['actionName', 'empiricalData']);
        if (extra.length) {
          throw new ToolRefusal(`Unsupported argument(s): ${extra.join(', ')}. Approval comes from the human and the signing key from the operator, not from the caller.`);
        }
        const actionName = typeof args.actionName === 'string' && args.actionName ? args.actionName : 'oaw.attest';
        if (!args.empiricalData || typeof args.empiricalData !== 'object' || Array.isArray(args.empiricalData)) {
          throw new ToolRefusal('empiricalData must be an object.');
        }
        const approval = await approveMint(actionName, args.empiricalData);
        const out = mintAttestation({ actionName, empiricalData: args.empiricalData, confirmedByHuman: true, seedHex: config.signingSeedHex });
        return { ...out, approval, signingKeySource: config.signingKeySource };
      }
      default:
        throw new Error(`Unknown tool: ${name}`);
    }
  }

  return async function handleRequest(msg) {
    if (!msg || typeof msg !== 'object' || Array.isArray(msg)) {
      return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } };
    }
    const { id, method, params } = msg;

    // A response from the client to a request this server sent (elicitation).
    if (method === undefined && id !== undefined && id !== null && ('result' in msg || 'error' in msg)) {
      const waiter = pending.get(id);
      if (waiter) {
        pending.delete(id);
        if ('error' in msg) waiter.reject(new Error(msg.error?.message || 'client error'));
        else waiter.resolve(msg.result);
      }
      return null;
    }
    if (id === undefined || id === null) return null; // notification

    const ok = (result) => ({ jsonrpc: '2.0', id, result });
    const err = (code, message) => ({ jsonrpc: '2.0', id, error: { code, message } });

    switch (method) {
      case 'initialize': {
        clientCapabilities = params?.capabilities && typeof params.capabilities === 'object' ? params.capabilities : {};
        const asked = params?.protocolVersion;
        return ok({
          protocolVersion: OAW_MCP_PROTOCOL_VERSIONS.includes(asked) ? asked : OAW_MCP_PROTOCOL_VERSIONS[0],
          capabilities: { tools: {} },
          serverInfo: OAW_MCP_SERVER_INFO,
        });
      }
      case 'ping':
        return ok({});
      case 'tools/list':
        return ok({ tools: OAW_MCP_TOOLS });
      case 'tools/call': {
        const name = params?.name;
        if (!name || typeof name !== 'string') return err(-32602, 'Missing tool name');
        if (!KNOWN_TOOLS.has(name)) return err(-32602, `Unknown tool: ${name}`);
        const args = params?.arguments ?? {};
        if (typeof args !== 'object' || Array.isArray(args)) return err(-32602, 'Tool arguments must be an object');
        try {
          const out = await runTool(name, args);
          return ok({
            content: [{ type: 'text', text: JSON.stringify(out, null, 2) }],
            structuredContent: out,
            isError: false,
          });
        } catch (e) {
          // Tool failures are tool results the model can see and react to, not protocol errors.
          const message = e?.message || String(e);
          return ok({
            content: [{ type: 'text', text: message }],
            structuredContent: { ok: false, gate: 'blocked', reason: message },
            isError: true,
          });
        }
      }
      default:
        return err(-32601, `Method not found: ${method}`);
    }
  };
}

export function startOawMcpServer({ env = process.env } = {}) {
  const write = (m) => process.stdout.write(JSON.stringify(m) + '\n');
  const handle = createOawMcpHandler({ send: write, env });
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      write({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
      return;
    }
    // Not awaited in order: a mint waiting on the human must not block the client's answer to it.
    handle(parsed).then(
      (resp) => { if (resp) write(resp); },
      (e) => write({ jsonrpc: '2.0', id: parsed?.id ?? null, error: { code: -32603, message: e?.message || String(e) } }),
    );
  });
}

// True when run directly, including through the npm bin symlink (sva-oaw-mcp).
function isMainModule() {
  if (!process.argv[1]) return false;
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isMainModule()) startOawMcpServer();
