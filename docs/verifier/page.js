// The verifier page: its buttons, and the page object that the site's agents act through (site-actions.js).
// The agents themselves run in ../runtime/, mounted by ../site.js. This page works without them.

import { verifyAnyReceipt } from './receipt-verify.js';
import { createPageSigner, mintSvaEr1 } from './receipt-mint.js';
import { runAttackSuite } from './oaw-guard.js';
import { proposePeerShare, approvePeerShare, describePeerShare } from './peer-consent.js';
import { sealAndWrap, auditClaim, sealForAgent, auditForAgent, verifyForAgent } from './checks.js';
import { inputsDigest, summarizeGraphRun, proposeAttestation, approveAttestation } from './attestation-gate.js';

const te = new TextEncoder();
const td = new TextDecoder('utf-8', { fatal: true });

const elConformance = document.getElementById('conformanceStatus');
const elAction = document.getElementById('actionLabel');
const elBadge = document.getElementById('verdictBadge');
const elOutput = document.getElementById('outputLog');
const elConfirmCard = document.getElementById('confirmCard');
const elConfirmSummary = document.getElementById('confirmSummary');
const elPeerConsentCard = document.getElementById('peerConsentCard');
const elPeerConsentSummary = document.getElementById('peerConsentSummary');
const elReceiptActions = document.getElementById('receiptActions');

function setResult(label, badgeState, payload) {
  elAction.textContent = label;
  const cls = badgeState === 'PASS' ? 'pass' : badgeState === 'WARN' ? 'warn' : badgeState === 'BLOCK' ? 'block' : 'idle';
  elBadge.className = 'badge ' + cls;
  elBadge.textContent = badgeState;
  elOutput.textContent = typeof payload === 'string' ? payload : JSON.stringify(payload, null, 2);
  elReceiptActions.hidden = true;
}

function canonical(value) {
  if (value === undefined) return 'null';
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
}

function toHex(buf) {
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');
}

async function sha256Bytes(bytes) {
  return toHex(await crypto.subtle.digest('SHA-256', bytes));
}

async function sha256Text(text) {
  return sha256Bytes(te.encode(text));
}

function b64EncodeUtf8(str) {
  const bytes = te.encode(str);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function b64DecodeBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

let pageSignerPromise = null;
const pageSigner = () => (pageSignerPromise ||= createPageSigner());

// Mint a complete SVA-ER/1 receipt with this page's key (receipt-mint.js), then check it with the page's own verifier,
// pinned to that key. The result carries everything someone else needs to check it: the receipt, the deliverable
// and the signer's public key.
async function mintAndCheckSvaEr1(rSan, events = []) {
  const signer = await pageSigner();
  const { receipt, deliverable } = await mintSvaEr1({ signer, rSan, events });
  const check = await verifyAnyReceipt(receipt, { expectedPublicKeys: signer.publicKeyHex, deliverable });
  return { verified: check.ok && check.outcome === 'verified', signerPublicKey: signer.publicKeyHex, deliverable, check, receipt };
}

let lastMinted = null;

function offerReceipt(minted) {
  lastMinted = minted;
  elReceiptActions.hidden = !minted?.verified;
}

async function createAndVerifyAer1V04(outputs) {
  const canonicalPayload = JSON.stringify({
    receipt_schema_version: '0.4',
    issuer_claims: { provenance_class: 'EXECUTED BY OAW-PEER-TOOL' },
    outputs,
  });
  const rawBytes = te.encode(canonicalPayload);
  const outputHash = 'sha256:' + await sha256Bytes(rawBytes);
  const metaBlock = {
    created_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
    id: '22222222-3333-4444-8555-666666666666',
    output_hash: outputHash,
    provenance_class: 'EXECUTED BY OAW-PEER-TOOL',
    receipt_schema_version: '0.4',
    tool: { name: 'sva-oaw-browser-tool', scope: 'oaw:verify', version: '1.0.0' },
  };
  const receipt = {
    ...metaBlock,
    verification_status: 'verified',
    canonical_bytes: b64EncodeUtf8(canonicalPayload),
    metadata_hash: 'sha256:' + await sha256Text(canonical(metaBlock)),
  };

  // Offline verification check
  const decodedBytes = b64DecodeBytes(receipt.canonical_bytes);
  const recomputedOutHash = 'sha256:' + await sha256Bytes(decodedBytes);
  const decodedPayload = JSON.parse(td.decode(decodedBytes));
  const recomputedMetaHash = 'sha256:' + await sha256Text(canonical({
    created_at: receipt.created_at,
    id: receipt.id,
    output_hash: receipt.output_hash,
    provenance_class: receipt.provenance_class,
    receipt_schema_version: receipt.receipt_schema_version,
    tool: { name: receipt.tool.name, scope: receipt.tool.scope, version: receipt.tool.version },
  }));
  const ok = (
    receipt.receipt_schema_version === '0.4' &&
    recomputedOutHash === receipt.output_hash &&
    recomputedMetaHash === receipt.metadata_hash &&
    decodedPayload.receipt_schema_version === '0.4'
  );
  return { ok, receiptFormat: 'aer-1-v0.4', receipt, recomputedOutHash, recomputedMetaHash };
}

let loadedArtifacts = null;

async function bootstrapSiteArtifacts() {
  try {
    const [mRes, nRes, lRes, cRes] = await Promise.all([
      fetch('./agent-manifest.json'),
      fetch('./sva_verifier_hub.network.json'),
      fetch('./links.json'),
      fetch('./.well-known/agent-card.json'),
    ]);
    const [manifest, network, links, card] = await Promise.all([
      mRes.json(), nRes.json(), lRes.json(), cRes.json(),
    ]);
    const conformant = (
      mRes.ok && nRes.ok && lRes.ok && cRes.ok &&
      manifest.profile === 'worldwide-agentic-web-mvp-0.3' &&
      manifest.inference?.key_disclosed_to_peers === false &&
      manifest.peer_policy?.default_private_context_policy === 'deny-all' &&
      network.commondefs?.private_context_policy === 'deny-by-default' &&
      Array.isArray(card.agentFacts?.trustStandards)
    );
    loadedArtifacts = { manifest, network, links, card, conformant };
    elConformance.textContent = conformant
      ? `Public files loaded · ${manifest.profile} · ${network.tools.filter((t) => t.instructions).length} agents`
      : 'Public files do not match the profile';
    elConformance.className = 'pill ' + (conformant ? 'ok' : 'bad');
  } catch (err) {
    elConformance.textContent = 'Manifest load error: ' + err.message;
    elConformance.className = 'pill bad';
  }
}

// The three inputs button 1 checks. Button 3 attests only what button 1 found on these same inputs.
function readGraphInputs() {
  return {
    peerInput: document.getElementById('peerPayloadInput').value,
    sourceEvidence: document.getElementById('evidenceInput').value,
    claim: document.getElementById('claimInput').value,
  };
}

let lastGraphRun = null;

// Button 1, also called before an agent may propose an attestation, so both follow one set of rules.
async function runChecks() {
  const inputs = readGraphInputs();
  const { peerInput, sourceEvidence, claim } = inputs;

  const hop1 = sealAndWrap('peer:agent_payload', peerInput);
  const hop2 = await mintAndCheckSvaEr1({ redacted: hop1.redactedCount, stegoRemoved: hop1.stegoRemoved });
  const hop3 = auditClaim(sourceEvidence, claim);
  const run = summarizeGraphRun({ digest: await inputsDigest(inputs), hop1, hop2, hop3 });
  lastGraphRun = run;
  const allClean = run.allClean;

  setResult('1. The checks', allClean ? 'PASS' : 'WARN', {
    network: loadedArtifacts?.network?.metadata?.name || 'sva_verifier_hub',
    frontAgent: 'trust_coordinator',
    hops: [
      { agent: 'privacy_sentinel', tool: 'website_seal_untrusted_text', effect: 'read', outcome: hop1 },
      { agent: 'receipt_arbiter', tool: 'website_verify_execution_receipt', effect: 'read', outcome: { verified: hop2.verified, deliverableSha256: hop2.receipt.statement.deliverableSha256, merkleRoot: hop2.receipt.statement.merkleRoot } },
      { agent: 'epistemic_judge', tool: 'website_audit_epistemic_claims', effect: 'read', outcome: hop3 },
    ],
    finalRecommendation: allClean ? 'READY_FOR_HUMAN_CONFIRMATION' : 'QUARANTINE_AND_REVIEW',
    failures: run.failures,
    inputsDigest: run.evidence.inputsDigest,
  });
  return run;
}

document.getElementById('btn-run-graph').addEventListener('click', runChecks);

document.getElementById('btn-verify-svaer1').addEventListener('click', async () => {
  const minted = await mintAndCheckSvaEr1({ node: 'sva_verifier_hub', checks: 4, status: 'verified' });
  setResult('2a. Self-test: mint and check an SVA-ER/1 receipt (own key)', minted.verified ? 'PASS' : 'BLOCK', { note: "This mints its own receipt with this page's key and checks it. It shows the browser's cryptography works; it does not show that any receipt you were given is genuine. Use 2c for that.", ...minted });
  offerReceipt(minted);
});

document.getElementById('btn-verify-aer1').addEventListener('click', async () => {
  const aer = await createAndVerifyAer1V04({ peer: 'sva_verifier_hub', interop: 'ietf-aer1-v0.4', verified: true });
  setResult('2b. Self-test: build and check an AER-1 v0.4 receipt (own receipt)', aer.ok ? 'PASS' : 'BLOCK', { note: "This builds its own AER-1 receipt (the format has no signature) and checks it. It shows the browser's cryptography works; it does not show that any receipt you were given is genuine. Use 2c for that.", ...aer });
});

let pendingIrreversibleAction = null;

async function proposeFromLastRun() {
  return proposeAttestation({
    lastRun: lastGraphRun,
    currentDigest: await inputsDigest(readGraphInputs()),
    destination: window.location.origin + window.location.pathname,
    network: loadedArtifacts?.network?.metadata?.name || 'sva_verifier_hub',
  });
}

document.getElementById('btn-irreversible-action').addEventListener('click', async () => {
  pendingIrreversibleAction = null;
  elConfirmCard.hidden = true;
  const attempt = await proposeFromLastRun();
  if (!attempt.ok) {
    setResult('3. Nothing to Attest Yet', 'BLOCK', { reason: attempt.reason, failures: attempt.failures || [] });
    return;
  }
  pendingIrreversibleAction = attempt.proposal;
  elConfirmSummary.textContent = JSON.stringify(pendingIrreversibleAction, null, 2);
  elConfirmCard.hidden = false;
  setResult('3. Awaiting Human Confirmation for Irreversible Action', 'WARN', {
    status: 'PENDING_HUMAN_CONFIRMATION',
    policy: 'MVP Profile 0.3 Section 5: runtime owns confirmation; model cannot auto-approve irreversible writes',
    proposal: pendingIrreversibleAction,
  });
});

// Sign a proposal a person has just approved: on the page's own card, or in the assistant's dialog.
async function signApproved(proposal) {
  const approval = approveAttestation({ proposal, currentDigest: await inputsDigest(readGraphInputs()) });
  if (!approval.ok) {
    setResult('3. Attestation Not Signed', 'BLOCK', { reason: approval.reason });
    return { ok: false, reason: approval.reason };
  }
  const minted = await mintAndCheckSvaEr1(approval.rSan, [
    { kind: 'oaw.agent_step', data: { action: proposal.action, effect: proposal.effect, destination: proposal.destination } },
    { kind: 'human.confirmation', data: { approved: true } },
  ]);
  setResult('3. Attestation Signed After Confirmation (kept on this page, not published)', minted.verified ? 'PASS' : 'BLOCK', {
    confirmed: true,
    action: proposal.action,
    effect: proposal.effect,
    published: false,
    howToCheck: 'Copy or download the receipt, then paste it into 2c with signerPublicKey as the trusted key and deliverable as the deliverable. sva-gate checks it the same way. This page makes a new key each time it loads, so keep the key shown with each receipt.',
    ...minted,
  });
  offerReceipt(minted);
  if (!minted.verified) return { ok: false, reason: 'The page could not verify the receipt it signed, so do not use it.' };
  return {
    ok: true,
    signed: true,
    published: false,
    signerPublicKey: minted.signerPublicKey,
    missionId: minted.receipt.statement.missionId,
    note: 'The receipt is on this page only. The visitor can press Copy Receipt or Download Receipt to keep it.',
  };
}

document.getElementById('btn-confirm-approve').addEventListener('click', async () => {
  if (!pendingIrreversibleAction) return;
  const proposal = pendingIrreversibleAction;
  pendingIrreversibleAction = null;
  elConfirmCard.hidden = true;
  await signApproved(proposal);
});

document.getElementById('btn-confirm-deny').addEventListener('click', () => {
  pendingIrreversibleAction = null;
  elConfirmCard.hidden = true;
  setResult('3. Irreversible Attestation Cancelled by User', 'BLOCK', {
    confirmed: false,
    gate: 'blocked',
    reason: 'User denied irreversible site action',
  });
});

// Button 4. The demo private context: a key and an SSN that must never leave, and one public tag.
function peerShareInputs() {
  return {
    peerNetworkUrl: 'https://eyeoverthink.github.io/sva-forge-guard/',
    slyData: {
      visitor_byok_key: 'sk-ant-USER-SECRET-NEVER-SHARED',
      private_ssn: '123-45-6789',
      public_correlation_tag: 'oaw-demo-01',
    },
    allowedFields: loadedArtifacts?.network?.commondefs?.allowed_sly_data_fields || [],
  };
}

let pendingPeerShare = null;
const PEER_LABEL = '4. Peer Consent & Private Context (sly_data)';

document.getElementById('btn-peer-consent').addEventListener('click', async () => {
  pendingPeerShare = null;
  elPeerConsentCard.hidden = true;
  const inputs = peerShareInputs();
  const attempt = await proposePeerShare(inputs);
  if (!attempt.ok) {
    setResult(PEER_LABEL + ': Nothing Shared', 'BLOCK', { reason: attempt.reason, peerNetworkUrl: inputs.peerNetworkUrl });
    return;
  }
  const { proposal } = attempt;
  const common = {
    peerOrigin: proposal.peerOrigin,
    peerNetworkUrl: proposal.peerNetworkUrl,
    privateContextPolicy: 'deny-by-default',
    allowedSlyDataFields: inputs.allowedFields,
    withheldSecretsAndPrivateFields: proposal.withheld,
    withheldReasons: proposal.reasons,
  };
  if (!attempt.needsConsent) {
    setResult(PEER_LABEL + ': Nothing Would Cross, So Nothing to Agree To', 'PASS', {
      status: 'NOTHING_TO_SHARE',
      ...common,
      forwardedToPeer: {},
      note: 'No field passes allowed_sly_data_fields and the secret checks, so the peer gets nothing and no consent is asked.',
    });
    return;
  }
  pendingPeerShare = proposal;
  elPeerConsentSummary.textContent = describePeerShare(proposal);
  elPeerConsentCard.hidden = false;
  setResult(PEER_LABEL + ': Waiting for Your Consent', 'WARN', {
    status: 'PENDING_CONSENT',
    ...common,
    fieldsThatWouldBeShared: proposal.fields,
    forwardedToPeer: {},
  });
});

document.getElementById('btn-peer-share').addEventListener('click', async () => {
  if (!pendingPeerShare) return;
  const proposal = pendingPeerShare;
  pendingPeerShare = null;
  elPeerConsentCard.hidden = true;
  const approval = await approvePeerShare({ proposal, ...peerShareInputs() });
  if (!approval.ok) {
    setResult(PEER_LABEL + ': Nothing Shared', 'BLOCK', { reason: approval.reason, forwardedToPeer: {} });
    return;
  }
  setResult(PEER_LABEL + ': Shared After Your Consent', 'PASS', {
    status: 'SHARED_WITH_CONSENT',
    peerOrigin: approval.peerOrigin,
    consent: approval.consent,
    forwardedToPeer: approval.forwarded,
    withheldSecretsAndPrivateFields: proposal.withheld,
  });
});

document.getElementById('btn-peer-deny').addEventListener('click', () => {
  if (!pendingPeerShare) return;
  const proposal = pendingPeerShare;
  pendingPeerShare = null;
  elPeerConsentCard.hidden = true;
  setResult(PEER_LABEL + ': You Chose Not to Share', 'BLOCK', {
    status: 'CONSENT_DENIED',
    peerOrigin: proposal.peerOrigin,
    forwardedToPeer: {},
  });
});

document.getElementById('btn-safety-checks').addEventListener('click', () => {
  // Each attack is built from this site's loaded manifest and network and run through the real checks
  // in oaw-guard.js; the output is what those checks returned.
  const suite = runAttackSuite({ manifest: loadedArtifacts?.manifest, network: loadedArtifacts?.network });
  setResult('5. MVP Section 6 Negative Interop & Budget Torture Suite', suite.ok ? 'PASS' : 'WARN', suite);
});

document.getElementById('btn-copy-receipt').addEventListener('click', async () => {
  if (!lastMinted) return;
  try {
    await navigator.clipboard.writeText(JSON.stringify(lastMinted.receipt, null, 2));
    elAction.textContent = 'Receipt copied. Signer key: ' + lastMinted.signerPublicKey;
  } catch (err) {
    elAction.textContent = 'Copy failed (' + err.message + '); use Download instead';
  }
});

document.getElementById('btn-download-receipt').addEventListener('click', () => {
  if (!lastMinted) return;
  const blob = new Blob([JSON.stringify(lastMinted.receipt, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `sva-er1-${lastMinted.receipt.statement.missionId}.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 0);
});

bootstrapSiteArtifacts();

// 2c. Verify a receipt someone gave you, against the key you trust. Verdicts: verified (intact and signed by your key),
// integrity_only (intact, but signer not established), or a failure with the reason.
document.getElementById('btn-verify-pasted').addEventListener('click', async () => {
  const label = '2c. Verify a receipt you were given';
  let receipt;
  try { receipt = JSON.parse(document.getElementById('receiptInput').value); } catch (e) { return setResult(label, 'BLOCK', 'Receipt is not valid JSON: ' + e.message); }
  if (receipt && receipt.receipt && !receipt.spec && !receipt.receipt_schema_version) receipt = receipt.receipt;   // accept an OPEG envelope too
  const res = await verifyAnyReceipt(receipt, {
    expectedPublicKeys: document.getElementById('trustedKeyInput').value,
    deliverable: document.getElementById('deliverableInput').value || null,
  });
  setResult(label, res.ok ? 'PASS' : res.outcome === 'integrity_only' ? 'WARN' : 'BLOCK', res);
});

// What the site's agents can do on this page (site-actions.js). An agent sees only sealed text, never a raw payload,
// and trusted keys come only from the visitor's own box.
const INPUT_IDS = { peerPayload: 'peerPayloadInput', sourceEvidence: 'evidenceInput', claim: 'claimInput' };
const valueOf = (id) => document.getElementById(id).value;
let agentProposal = null;

export const page = {
  /** Check a text, or the page's payload box when no text is given. */
  seal({ text } = {}) {
    return sealForAgent(text ?? valueOf(INPUT_IDS.peerPayload));
  },

  /** Compare a claim with its source, using the page's boxes for whatever is not given. */
  audit({ sourceText, claim } = {}) {
    return auditForAgent(sourceText ?? valueOf(INPUT_IDS.sourceEvidence), claim ?? valueOf(INPUT_IDS.claim));
  },

  /** Check a receipt, or the one in the page's box, against the keys the visitor typed. */
  async verify({ receiptJson } = {}) {
    const fromPage = receiptJson === undefined;
    const trustedKeys = valueOf('trustedKeyInput');
    const result = await verifyForAgent(fromPage ? valueOf('receiptInput') : receiptJson, {
      trustedKeys,
      deliverable: fromPage ? valueOf('deliverableInput') : null,
    });
    return { ...result, visitorGaveTrustedKey: Boolean(trustedKeys.trim()) };
  },

  /** Put text in the page's three boxes. The visitor sees it and can edit it. */
  fill(fields = {}) {
    const filled = [];
    for (const [name, id] of Object.entries(INPUT_IDS)) {
      if (typeof fields[name] !== 'string') continue;
      document.getElementById(id).value = fields[name];
      filled.push(name);
    }
    if (!filled.length) return { ok: false, reason: 'Nothing to fill in: give peerPayload, sourceEvidence or claim.' };
    return { ok: true, filled };
  },

  /** Run all three checks now and keep a proposal only if every one passed. Signs nothing. */
  async prepareAttestation() {
    agentProposal = null;
    if (!valueOf(INPUT_IDS.sourceEvidence).trim() || !valueOf(INPUT_IDS.claim).trim()) {
      return { ok: false, reason: 'Fill in the source evidence and the claim on the page first.' };
    }
    await runChecks();
    const attempt = await proposeFromLastRun();
    if (!attempt.ok) {
      const why = attempt.failures?.length ? ` ${attempt.failures.join('; ')}.` : '';
      return { ok: false, reason: `The page's checks did not pass, so there is nothing to sign.${why}` };
    }
    agentProposal = attempt.proposal;
    return {
      ok: true,
      claim: sealAndWrap('claim', valueOf(INPUT_IDS.claim)).sealedText,
      evidence: { ...attempt.proposal.args.evidence },
      destination: attempt.proposal.destination,
    };
  },

  /** Sign the proposal the visitor has just approved. Refuses if nothing was prepared or a box changed since. */
  async signPrepared() {
    const proposal = agentProposal;
    agentProposal = null;
    if (!proposal) return { ok: false, reason: 'Nothing was prepared for signing.' };
    return signApproved(proposal);
  },
};
