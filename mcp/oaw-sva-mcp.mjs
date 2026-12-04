#!/usr/bin/env node
// Zero-dependency stdio JSON-RPC 2.0 MCP Server for SVA Open Agentic Web Node.

import path from 'node:path';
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

export const OAW_MCP_TOOLS = [
  {
    name: 'oaw_validate_manifest',
    description: 'Validate the hosted Open Agentic Web MVP Profile 0.3 bundle (agent-manifest.json, network graph, links.json, .well-known/agent-card.json).',
    inputSchema: { type: 'object', properties: {} },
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
  },
  {
    name: 'oaw_verify_receipt',
    description: 'Verify an OPEG/1 S4_COMMIT envelope carrying an SVA-ER/1 or IETF AER-1 v0.4 receipt fail-closed. pass needs a receipt signed by one of expectedPublicKeys; otherwise integrity_only.',
    inputSchema: {
      type: 'object',
      required: ['opegEnvelope'],
      properties: {
        opegEnvelope: { type: 'object' },
        deliverableText: { type: 'string' },
        expectedPublicKeys: { type: 'array', items: { type: 'string' }, description: 'Hex Ed25519 key(s) allowed to have signed. Without them an intact receipt is gate integrity_only, not pass.' },
        allowUnpinned: { type: 'boolean', description: 'Accept any signer (demos only).' },
      },
    },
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
  },
  {
    name: 'oaw_mint_attestation',
    description: 'Mint an Ed25519 + RFC 6962 Merkle SVA-ER/1 attestation for an irreversible agent action (requires confirmedByHuman=true).',
    inputSchema: {
      type: 'object',
      required: ['empiricalData', 'confirmedByHuman'],
      properties: {
        actionName: { type: 'string' },
        empiricalData: { type: 'object' },
        confirmedByHuman: { type: 'boolean' },
        seedHex: { type: 'string' },
      },
    },
  },
];

function runTool(name, args = {}) {
  switch (name) {
    case 'oaw_validate_manifest':
      return validateOpenAgenticSite(DOCS_DIR);
    case 'oaw_seal_peer_payload':
      return sealPeerPayload(args);
    case 'oaw_verify_receipt':
      return verifyAgentReceipt(args);
    case 'oaw_audit_agent_claim':
      return auditAgentClaim(args);
    case 'oaw_mint_attestation':
      return mintAttestation(args);
    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}

export function createOawMcpHandler() {
  return function handleRequest(msg) {
    if (!msg || typeof msg !== 'object') {
      return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } };
    }
    const { id, method, params } = msg;
    if (method === 'notifications/initialized' || id === undefined) return null;

    const ok = (result) => ({ jsonrpc: '2.0', id, result });
    const err = (code, message) => ({ jsonrpc: '2.0', id, error: { code, message } });

    switch (method) {
      case 'initialize':
        return ok({
          protocolVersion: '2024-11-05',
          capabilities: { tools: {} },
          serverInfo: OAW_MCP_SERVER_INFO,
        });
      case 'ping':
        return ok({});
      case 'tools/list':
        return ok({ tools: OAW_MCP_TOOLS });
      case 'tools/call': {
        const name = params?.name;
        if (!name || typeof name !== 'string') return err(-32602, 'Missing tool name');
        try {
          const out = runTool(name, params?.arguments || {});
          return ok({
            content: [{ type: 'text', text: JSON.stringify(out, null, 2) }],
            structuredContent: out,
            isError: false,
          });
        } catch (e) {
          return err(-32602, e?.message || String(e));
        }
      }
      default:
        return err(-32601, `Method not found: ${method}`);
    }
  };
}

export function startOawMcpServer() {
  const handle = createOawMcpHandler();
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }) + '\n');
      return;
    }
    const resp = handle(parsed);
    if (resp) process.stdout.write(JSON.stringify(resp) + '\n');
  });
}

const isMain = process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop());
if (isMain) startOawMcpServer();
