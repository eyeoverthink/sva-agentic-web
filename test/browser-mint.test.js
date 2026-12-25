// The page's receipt minter (docs/verifier/receipt-mint.js) run in Node's WebCrypto. Its receipts must pass both the
// page's verifier and sva-gate's, pinned to the page's key, and fail when anything is changed.
import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluateSvaEr1 } from '@eyeoverthink/sva-gate';
import { createPageSigner, mintSvaEr1 } from '../docs/verifier/receipt-mint.js';
import { verifyAnyReceipt } from '../docs/verifier/receipt-verify.js';

const rSan = { network: 'sva_verifier_hub', claimsVerified: true, confirmedByHuman: true };

test('a page receipt is complete and verifies in the page verifier and in sva-gate, pinned to the page key', async () => {
  const signer = await createPageSigner();
  const { receipt, deliverable, publicKeyHex } = await mintSvaEr1({ signer, rSan, events: [
    { kind: 'oaw.agent_step', data: { action: 'publish_signed_attestation' } },
    { kind: 'human.confirmation', data: { approved: true } },
  ] });
  assert.equal(publicKeyHex, signer.publicKeyHex);
  assert.equal(receipt.agency.publicKey, signer.publicKeyHex);
  assert.match(receipt.statementSig, /^[0-9a-f]{128}$/);
  assert.equal(receipt.entries.length, 3);
  assert.equal(receipt.entries.at(-1).kind, 'mission.complete');

  const page = await verifyAnyReceipt(receipt, { expectedPublicKeys: publicKeyHex, deliverable });
  assert.equal(page.outcome, 'verified'); assert.equal(page.deliverable, 'verified'); assert.equal(page.merkleEncoding, 'rfc6962');

  const gate = evaluateSvaEr1({ receipt, deliverable, expectedPublicKeys: [publicKeyHex] });
  assert.equal(gate.ok, true); assert.equal(gate.outcome, 'verified'); assert.equal(gate.deliverable, 'verified');

  // Survives a JSON round trip, as it would after Copy or Download.
  const copied = JSON.parse(JSON.stringify(receipt));
  assert.equal(evaluateSvaEr1({ receipt: copied, deliverable, expectedPublicKeys: [publicKeyHex] }).ok, true);
});

test('Merkle proofs hold for every tree size sva-gate would build', async () => {
  const signer = await createPageSigner();
  for (let n = 0; n <= 6; n++) {
    const events = Array.from({ length: n }, (_, i) => ({ kind: 'tool.call', data: { step: i + 1 } }));
    const { receipt, deliverable } = await mintSvaEr1({ signer, rSan: { n }, events });
    assert.equal(receipt.statement.size, n + 1);
    assert.equal(evaluateSvaEr1({ receipt, deliverable, expectedPublicKeys: [signer.publicKeyHex] }).ok, true, `size ${n + 1}`);
    assert.equal((await verifyAnyReceipt(receipt, { expectedPublicKeys: signer.publicKeyHex })).ok, true, `page size ${n + 1}`);
  }
});

test('changing the receipt, the deliverable or the trusted key fails', async () => {
  const signer = await createPageSigner();
  const other = await createPageSigner();
  const { receipt, deliverable } = await mintSvaEr1({ signer, rSan, events: [{ kind: 'tool.call', data: { step: 1 } }] });
  const pin = { expectedPublicKeys: [signer.publicKeyHex] };
  for (const mutate of [
    (r) => { r.statement.deliverableSha256 = 'f'.repeat(64); },
    (r) => { r.entries[0].data.step = 2; },
    (r) => { r.entries[1].sig = '0'.repeat(128); },
    (r) => { r.entries[0].proof[0].hash = 'e'.repeat(64); },
    (r) => { r.entries.pop(); r.statement.entries -= 1; },
    (r) => { r.agency.publicKey = other.publicKeyHex; },
  ]) {
    const r = structuredClone(receipt); mutate(r);
    assert.equal(evaluateSvaEr1({ receipt: r, ...pin }).ok, false);
    assert.equal((await verifyAnyReceipt(r, pin)).ok, false);
  }
  assert.equal(evaluateSvaEr1({ receipt, deliverable: deliverable + ' ', ...pin }).ok, false);
  assert.equal(evaluateSvaEr1({ receipt, expectedPublicKeys: [other.publicKeyHex] }).outcome, 'untrusted_signer');
  assert.equal((await verifyAnyReceipt(receipt, {})).outcome, 'integrity_only');
});

test('the page key exposes no private key material', async () => {
  const signer = await createPageSigner();
  assert.deepEqual(Object.keys(signer).sort(), ['fxId', 'publicKeyHex', 'sign']);
  await assert.rejects(mintSvaEr1({ rSan }), /signer/);
  await assert.rejects(mintSvaEr1({ signer, rSan: [] }), /plain JSON object/);
});
