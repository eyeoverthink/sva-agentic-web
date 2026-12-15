// What button 3 may attest, decided from what button 1 actually found.
//
// Button 1 runs three checks on the text in the page's inputs: the privacy sentinel (secrets, hidden characters,
// instruction-like text), a receipt check, and the claim audit. Button 3 proposes a signed attestation. It may say
// the claims were verified only when button 1 ran on the same inputs and every check passed. Operator approval is
// never part of the proposal: it is recorded only when a person presses Approve.
//
// Pure functions with WebCrypto only, so the same code runs in the browser and in Node's tests.

import { canonical, sha256Hex } from './receipt-verify.js';

const te = new TextEncoder();

// Digest of the three inputs button 1 reads, so button 3 can tell whether they changed since it ran.
export function inputsDigest({ peerInput = '', sourceEvidence = '', claim = '' } = {}) {
  return sha256Hex(te.encode(canonical({ peerInput: String(peerInput), sourceEvidence: String(sourceEvidence), claim: String(claim) })));
}

// One definition of "every check passed", used by button 1's verdict and by button 3.
export function summarizeGraphRun({ digest, hop1, hop2, hop3 }) {
  if (typeof digest !== 'string' || !/^[0-9a-f]{64}$/.test(digest)) throw new Error('summarizeGraphRun: digest must be a sha256 hex string');
  const evidence = {
    inputsDigest: digest,
    receiptVerified: hop2?.verified === true,
    merkleRoot: hop2?.receipt?.statement?.merkleRoot ?? null,
    claimAuditOk: hop3?.ok === true,
    newTerms: Array.isArray(hop3?.newTerms) ? [...hop3.newTerms] : [],
    injectionFlagged: hop1?.injectionFlagged !== false,
    stegoRemoved: Number.isFinite(hop1?.stegoRemoved) ? hop1.stegoRemoved : null,
  };
  const failures = [];
  if (!evidence.receiptVerified) failures.push('receipt did not verify');
  if (!evidence.claimAuditOk) failures.push('claim has terms not in the source evidence: ' + (evidence.newTerms.join(', ') || 'unknown'));
  if (evidence.injectionFlagged) failures.push('peer payload has instruction-like text');
  if (evidence.stegoRemoved !== 0) failures.push('peer payload had hidden characters');
  return Object.freeze({ allClean: failures.length === 0, failures: Object.freeze(failures), evidence: Object.freeze(evidence) });
}

// Button 3: propose an attestation only from a clean button 1 run on the inputs as they are now.
export function proposeAttestation({ lastRun, currentDigest, destination, network = 'sva_verifier_hub' }) {
  if (!lastRun) return { ok: false, reason: 'Run button 1 first. Nothing has been checked yet.' };
  if (lastRun.evidence.inputsDigest !== currentDigest) {
    return { ok: false, reason: 'The inputs changed after button 1 ran. Run button 1 again on what you want attested.' };
  }
  if (!lastRun.allClean) {
    return { ok: false, reason: 'Button 1 did not pass, so there is nothing verified to attest.', failures: [...lastRun.failures] };
  }
  return {
    ok: true,
    proposal: {
      action: 'publish_signed_attestation',
      effect: 'irreversible',
      destination,
      args: { network, claimsVerified: true, evidence: { ...lastRun.evidence } },
    },
  };
}

// At Approve: the proposal must still match the inputs, and approval comes from the press itself.
export function approveAttestation({ proposal, currentDigest }) {
  if (!proposal) return { ok: false, reason: 'No attestation is waiting for approval.' };
  if (proposal.args?.evidence?.inputsDigest !== currentDigest) {
    return { ok: false, reason: 'The inputs changed while the approval was open. Run button 1 again.' };
  }
  return { ok: true, rSan: { ...proposal.args, operatorApproved: true, confirmedByHuman: true } };
}
