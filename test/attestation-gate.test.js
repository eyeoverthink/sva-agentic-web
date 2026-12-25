// Button 3 may attest only what button 1 found: a clean run on the same inputs. Approval comes only from Approve.
import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluateSvaEr1 } from '@eyeoverthink/sva-gate';
import { inputsDigest, summarizeGraphRun, proposeAttestation, approveAttestation } from '../docs/verifier/attestation-gate.js';
import { createPageSigner, mintSvaEr1 } from '../docs/verifier/receipt-mint.js';

const inputs = { peerInput: 'Delivery note for order 1042.', sourceEvidence: 'Order 1042 shipped v2.3', claim: 'Order 1042 shipped v2.3' };
const cleanHops = {
  hop1: { injectionFlagged: false, stegoRemoved: 0, redactedCount: 0 },
  hop2: { verified: true, receipt: { statement: { merkleRoot: 'ab'.repeat(32) } } },
  hop3: { ok: true, newTerms: [] },
};
const dest = 'https://example.test/';

async function cleanRun(i = inputs) {
  return summarizeGraphRun({ digest: await inputsDigest(i), ...cleanHops });
}

test('with no button 1 run, button 3 proposes nothing', async () => {
  const r = proposeAttestation({ lastRun: null, currentDigest: await inputsDigest(inputs), destination: dest });
  assert.equal(r.ok, false);
  assert.match(r.reason, /button 1 first/);
});

test('a clean run on the same inputs gives a proposal with its evidence and no operator approval', async () => {
  const run = await cleanRun();
  assert.equal(run.allClean, true);
  const r = proposeAttestation({ lastRun: run, currentDigest: await inputsDigest(inputs), destination: dest });
  assert.equal(r.ok, true);
  assert.equal(r.proposal.args.claimsVerified, true);
  assert.equal('operatorApproved' in r.proposal.args, false);
  assert.equal(r.proposal.args.evidence.inputsDigest, run.evidence.inputsDigest);
  assert.equal(r.proposal.args.evidence.receiptVerified, true);
  assert.equal(r.proposal.args.evidence.claimAuditOk, true);
});

for (const [name, hops, expect] of [
  ['the receipt did not verify', { ...cleanHops, hop2: { verified: false } }, /receipt did not verify/],
  ['the claim adds terms', { ...cleanHops, hop3: { ok: false, newTerms: ['2.4'] } }, /not in the source evidence: 2\.4/],
  ['the payload has instruction-like text', { ...cleanHops, hop1: { ...cleanHops.hop1, injectionFlagged: true } }, /instruction-like/],
  ['the payload had hidden characters', { ...cleanHops, hop1: { ...cleanHops.hop1, stegoRemoved: 3 } }, /hidden characters/],
  ['a check result is missing', { hop1: {}, hop2: {}, hop3: {} }, /receipt did not verify/],
]) {
  test(`button 3 refuses when ${name}`, async () => {
    const run = summarizeGraphRun({ digest: await inputsDigest(inputs), ...hops });
    assert.equal(run.allClean, false);
    assert.ok(run.failures.some((f) => expect.test(f)), run.failures.join('; '));
    const r = proposeAttestation({ lastRun: run, currentDigest: await inputsDigest(inputs), destination: dest });
    assert.equal(r.ok, false);
    assert.match(r.reason, /did not pass/);
    assert.deepEqual(r.failures, [...run.failures]);
  });
}

test('button 3 refuses when the inputs changed after button 1 ran', async () => {
  const run = await cleanRun();
  const changed = await inputsDigest({ ...inputs, claim: 'Order 1042 shipped v2.4' });
  const r = proposeAttestation({ lastRun: run, currentDigest: changed, destination: dest });
  assert.equal(r.ok, false);
  assert.match(r.reason, /inputs changed/);
});

test('approve refuses when the inputs changed while the card was open, and sets approval only on the press', async () => {
  const run = await cleanRun();
  const { proposal } = proposeAttestation({ lastRun: run, currentDigest: run.evidence.inputsDigest, destination: dest });
  const changed = await inputsDigest({ ...inputs, sourceEvidence: 'something else' });
  assert.equal(approveAttestation({ proposal, currentDigest: changed }).ok, false);
  assert.equal(approveAttestation({ proposal: null, currentDigest: changed }).ok, false);
  const ok = approveAttestation({ proposal, currentDigest: run.evidence.inputsDigest });
  assert.equal(ok.ok, true);
  assert.equal(ok.rSan.operatorApproved, true);
  assert.equal(ok.rSan.claimsVerified, true);
  assert.equal('operatorApproved' in proposal.args, false);
});

test('the signed attestation carries the evidence and verifies in sva-gate', async () => {
  const run = await cleanRun();
  const { proposal } = proposeAttestation({ lastRun: run, currentDigest: run.evidence.inputsDigest, destination: dest });
  const { rSan } = approveAttestation({ proposal, currentDigest: run.evidence.inputsDigest });
  const signer = await createPageSigner();
  const { receipt, deliverable } = await mintSvaEr1({ signer, rSan, events: [{ kind: 'human.confirmation', data: { approved: true } }] });
  assert.equal(JSON.parse(deliverable).evidence.inputsDigest, run.evidence.inputsDigest);
  const v = await evaluateSvaEr1({ receipt, deliverable, expectedPublicKeys: [signer.publicKeyHex] });
  assert.equal(v.outcome, 'verified');
});

test('summarizeGraphRun rejects a missing digest', () => {
  assert.throws(() => summarizeGraphRun({ digest: 'x', ...cleanHops }), /digest/);
});
