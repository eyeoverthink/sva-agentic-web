// The browser verifier (docs/verifier/receipt-verify.js) run in Node's WebCrypto, against receipts minted by sva-gate.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mintSvaEr1 } from '@eyeoverthink/sva-gate';
import { verifyAnyReceipt, isSmallOrderKey, merkleLeaf, merkleNode } from '../docs/verifier/receipt-verify.js';

test('a genuine receipt verifies only against the key the visitor names', async () => {
  const m = mintSvaEr1({ rSan: { answer: 42 }, events: [{ kind: 'tool.call', data: { step: 1 } }] });
  const ok = await verifyAnyReceipt(m.receipt, { expectedPublicKeys: m.publicKeyHex, deliverable: m.deliverable });
  assert.equal(ok.ok, true); assert.equal(ok.trust, 'pinned'); assert.equal(ok.deliverable, 'verified');
  assert.equal((await verifyAnyReceipt(m.receipt, {})).outcome, 'integrity_only');
  const stranger = mintSvaEr1({ rSan: { answer: 42 }, seedHex: 'cd'.repeat(32) });
  assert.equal((await verifyAnyReceipt(stranger.receipt, { expectedPublicKeys: m.publicKeyHex })).outcome, 'untrusted_signer');
});

test('tampering anywhere fails', async () => {
  const m = mintSvaEr1({ rSan: { answer: 42 }, events: [{ kind: 'tool.call', data: { step: 1 } }] });
  const opts = { expectedPublicKeys: m.publicKeyHex };
  for (const mutate of [
    (r) => { r.statement.deliverableSha256 = 'f'.repeat(64); },
    (r) => { r.entries[0].data.step = 2; },
    (r) => { r.entries[0].sig = '0'.repeat(128); },
    (r) => { r.entries[0].proof[0] && (r.entries[0].proof[0].hash = 'e'.repeat(64)); r.statement.size += 0; },
  ]) {
    const r = structuredClone(m.receipt); mutate(r);
    assert.equal((await verifyAnyReceipt(r, opts)).ok, false);
  }
  assert.equal((await verifyAnyReceipt(m.receipt, { ...opts, deliverable: m.deliverable + ' ' })).ok, false);
});

test('small-order keys are refused even when listed as trusted', async () => {
  const m = mintSvaEr1({ rSan: { a: 1 } }), r = structuredClone(m.receipt), id = '01' + '00'.repeat(31), sig = id + '00'.repeat(32);
  r.agency.publicKey = id; r.statementSig = sig; for (const e of r.entries) { e.signer = id; e.sig = sig; }
  const v = await verifyAnyReceipt(r, { expectedPublicKeys: id });
  assert.equal(v.ok, false); assert.match(v.reason, /weak_key/);
  assert.equal(isSmallOrderKey('26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85'), true);
  assert.equal(isSmallOrderKey(m.publicKeyHex), false);
});

test('Merkle hashing is RFC 6962 over raw bytes, and receipts from sva-gate 1.x still check out', async () => {
  // RFC 6962 for two leaves a, b: SHA-256(0x01 || SHA-256(0x00 || a) || SHA-256(0x00 || b)) over raw bytes.
  const { createHash } = await import('node:crypto');
  const a = 'aa'.repeat(32), b = 'bb'.repeat(32), h = (...x) => createHash('sha256').update(Buffer.concat(x)).digest('hex');
  const la = h(Buffer.from([0]), Buffer.from(a, 'hex')), lb = h(Buffer.from([0]), Buffer.from(b, 'hex'));
  assert.equal(await merkleLeaf(a), la);
  assert.equal(await merkleNode(la, lb), h(Buffer.from([1]), Buffer.from(la, 'hex'), Buffer.from(lb, 'hex')));
  const m = mintSvaEr1({ rSan: { a: 1 }, events: [{ kind: 'x', data: {} }, { kind: 'y', data: {} }] });
  const v = await verifyAnyReceipt(m.receipt, { expectedPublicKeys: m.publicKeyHex });
  assert.equal(v.ok, true);
  assert.ok(['rfc6962', 'legacy-hex-text'].includes(v.merkleEncoding));
});
