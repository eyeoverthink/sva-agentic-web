// Mint a complete SVA-ER/1 receipt in the browser with WebCrypto only. No DOM, so Node tests import it too.
//
// The receipt has the same shape @eyeoverthink/sva-gate 2.0 mintSvaEr1 produces: signed entries ending in a
// mission.complete entry that commits to the deliverable, an RFC 6962 Merkle proof per entry, a signed statement,
// and the signer's public key. So the page's own verifier (receipt-verify.js), sva-gate's evaluateSvaEr1, or anyone
// else can check it, given the signer key. The private key is created non-extractable and never leaves the page.

import { canonical, sha256Hex, merkleLeaf, merkleNode, hexToBytes } from './receipt-verify.js';

const te = new TextEncoder();
const toHex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');
const RFC3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;

/** A signing key for this page. The private key can't be exported; the public key is what others pin. */
export async function createPageSigner() {
  const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']);
  const publicKeyHex = toHex(await crypto.subtle.exportKey('raw', kp.publicKey));
  const h = (await sha256Hex(hexToBytes(publicKeyHex))).slice(0, 16);
  const fxId = `fx-${h.slice(0, 4)}-${h.slice(4, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}`;
  const sign = async (message) => toHex(await crypto.subtle.sign({ name: 'Ed25519' }, kp.privateKey, te.encode(message)));
  return { publicKeyHex, fxId, sign };
}

// Same tree and proof layout as sva-gate's buildMerkle (odd node carried up, no step recorded for it).
async function buildMerkle(hashes) {
  const levels = [await Promise.all(hashes.map((h) => merkleLeaf(h)))];
  while (levels[levels.length - 1].length > 1) {
    const prev = levels[levels.length - 1];
    const next = [];
    for (let i = 0; i < prev.length; i += 2) next.push(i + 1 < prev.length ? await merkleNode(prev[i], prev[i + 1]) : prev[i]);
    levels.push(next);
  }
  const proofOf = (seq) => {
    let idx = seq - 1;
    const steps = [];
    for (let lvl = 0; lvl < levels.length - 1; lvl++) {
      const row = levels[lvl];
      if (idx % 2 === 0 && idx + 1 === row.length) { idx = Math.floor(idx / 2); continue; }
      steps.push({ hash: idx % 2 === 0 ? row[idx + 1] : row[idx - 1], left: idx % 2 === 1 });
      idx = Math.floor(idx / 2);
    }
    return steps;
  };
  return { root: levels[levels.length - 1][0], proofOf };
}

/**
 * Mint an SVA-ER/1 receipt. events are the steps before completion ({ kind, actor?, data?, ts? }); a mission.complete
 * entry committing to canonical(rSan) is always added last. Returns { receipt, deliverable, publicKeyHex }.
 */
export async function mintSvaEr1({
  signer,
  rSan,
  events = [],
  agencyName = 'sva-agentic-web (browser)',
  missionId = null,
  issuedAt = new Date().toISOString(),
  clockStatus = 'unattested',
} = {}) {
  if (!signer || typeof signer.sign !== 'function' || !/^[0-9a-f]{64}$/.test(String(signer.publicKeyHex))) throw new Error('mintSvaEr1 needs a signer from createPageSigner()');
  if (!rSan || typeof rSan !== 'object' || Array.isArray(rSan)) throw new Error('mintSvaEr1 requires rSan to be a plain JSON object');
  if (!['attested', 'drift', 'unattested'].includes(clockStatus)) throw new Error('clockStatus must be attested, drift, or unattested');
  if (!RFC3339.test(String(issuedAt))) throw new Error('issuedAt must be an RFC 3339 timestamp');

  const deliverable = canonical(rSan);
  const delivSha = await sha256Hex(te.encode(deliverable));
  const mission = missionId || 'oaw_' + delivSha.slice(0, 12);

  const rows = [];
  let prev = '0'.repeat(64);
  const push = async (core) => {
    const hash = await sha256Hex(te.encode(canonical(core)));
    rows.push({ ...core, hash, sig: await signer.sign(hash), signer: signer.publicKeyHex });
    prev = hash;
  };
  for (const ev of events) {
    await push({
      seq: rows.length + 1,
      ts: RFC3339.test(String(ev.ts)) ? ev.ts : issuedAt,
      kind: String(ev.kind || 'tool.call'),
      actor: String(ev.actor || signer.fxId),
      data: { missionId: mission, ...(ev.data && typeof ev.data === 'object' ? ev.data : {}) },
      prev,
    });
  }
  await push({ seq: rows.length + 1, ts: issuedAt, kind: 'mission.complete', actor: signer.fxId, data: { id: mission, resultHash: delivSha }, prev });

  const { root, proofOf } = await buildMerkle(rows.map((r) => r.hash));
  const statement = {
    type: 'sva-er.statement',
    missionId: mission,
    deliverableSha256: delivSha,
    merkleRoot: root,
    merkle: 'rfc6962-sha256',
    size: rows.length,
    entries: rows.length,
    clock: { status: clockStatus, issuedAt, maxSkewSec: 300 },
  };
  const receipt = {
    spec: 'sva-er/1',
    agency: { name: agencyName, publicKey: signer.publicKeyHex },
    statement,
    statementSig: await signer.sign(canonical(statement)),
    entries: rows.map((r) => ({ ...r, proof: proofOf(r.seq) })),
  };
  return { receipt, deliverable, publicKeyHex: signer.publicKeyHex };
}
