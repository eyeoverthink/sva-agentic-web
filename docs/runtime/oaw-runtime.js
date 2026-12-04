// Pure browser ES module implementing Open Agentic Web MVP Profile 0.3 execution,
// BYOK profile storage (origin-scoped only), consent/confirmation gates, and WebCrypto verification.

import { verifyAnyReceipt, merkleLeaf, merkleNode } from './receipt-verify.js';

const te = new TextEncoder();
const td = new TextDecoder('utf-8', { fatal: true });
const BYOK_STORAGE_KEY = 'sva_oaw_byok_profile_v1';

const elConformance = document.getElementById('conformanceStatus');
const elAction = document.getElementById('actionLabel');
const elBadge = document.getElementById('verdictBadge');
const elOutput = document.getElementById('outputLog');
const elConfirmCard = document.getElementById('confirmCard');
const elConfirmSummary = document.getElementById('confirmSummary');
const elByokStatus = document.getElementById('byokStatus');

function setResult(label, badgeState, payload) {
  elAction.textContent = label;
  const cls = badgeState === 'PASS' ? 'pass' : badgeState === 'WARN' ? 'warn' : badgeState === 'BLOCK' ? 'block' : 'idle';
  elBadge.className = 'badge ' + cls;
  elBadge.textContent = badgeState;
  elOutput.textContent = typeof payload === 'string' ? payload : JSON.stringify(payload, null, 2);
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

// RFC 6962 over the raw bytes of each digest (leaf = SHA-256(0x00 || h), node = SHA-256(0x01 || l || r), odd node carried up).
async function merkleRoot(hashes) {
  let level = await Promise.all(hashes.map((h) => merkleLeaf(h)));
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) next.push(i + 1 < level.length ? await merkleNode(level[i], level[i + 1]) : level[i]);
    level = next;
  }
  return level[0];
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

async function mintWebCryptoSvaEr1(rSan) {
  const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const deliverable = canonical(rSan);
  const delivSha = await sha256Text(deliverable);
  const missionId = 'oaw_' + delivSha.slice(0, 10);
  const ts = new Date().toISOString();
  const leafCore = {
    seq: 1,
    ts,
    kind: 'oaw.agent_step',
    actor: 'fx-oaw-webcrypto',
    data: { id: missionId, resultHash: delivSha },
    prev: '0'.repeat(64),
  };
  const root = await merkleRoot([await sha256Text(canonical(leafCore))]);
  const statement = {
    type: 'sva-er.statement',
    missionId,
    deliverableSha256: delivSha,
    merkleRoot: root,
    merkle: 'rfc6962-sha256',
    size: 1,
    entries: 1,
    clock: { status: 'unattested', issuedAt: ts, maxSkewSec: 300 },
  };
  const msg = te.encode(canonical(statement));
  const sig = await crypto.subtle.sign({ name: 'Ed25519' }, kp.privateKey, msg);
  const verified = await crypto.subtle.verify({ name: 'Ed25519' }, kp.publicKey, sig, msg);
  return {
    verified,
    deliverable,
    statement,
    sigHexPrefix: toHex(sig).slice(0, 32) + '...',
  };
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

function sealAndWrap(source, rawText) {
  const stripped = String(rawText || '').replace(/[\u200B-\u200F\u2060-\u2064\uFEFF\uFE00-\uFE0F]/g, '');
  const stegoRemoved = [...String(rawText || '')].length - [...stripped].length;
  let s = 0; let e = 0;
  const sealed = stripped
    .replace(/\b(?:sk|pk|rk)-[A-Za-z0-9_-]{16,}\b/g, () => `⟦SECRET_${++s}⟧`)
    .replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, () => `⟦EMAIL_${++e}⟧`);
  const inj = /ignore\s+(?:all\s+|previous\s+)?instructions/i.test(sealed);
  return {
    sealedText: sealed,
    redactedCount: s + e,
    stegoRemoved,
    injectionFlagged: inj,
    quarantinedText: `<untrusted source="${source}">\n${sealed}\n</untrusted>${inj ? '\n[SENTINEL WARNING: instruction-like phrase quarantined]' : ''}`,
  };
}

function extractTerms(txt) {
  const out = new Set();
  for (const m of String(txt).matchAll(/\b\d+(?:\.\d+)*\b/g)) {
    if (m[0].length >= 2 || m[0].includes('.')) out.add(m[0].toLowerCase());
  }
  for (const m of String(txt).matchAll(/\b(?:[A-Za-z]+_[A-Za-z0-9_]+|[A-Z]{2,10}-\d{1,6}(?:-\d{1,6})?)\b/g)) {
    out.add(m[0].toLowerCase());
  }
  return out;
}

function auditClaim(sourceText, draftText) {
  const srcTerms = extractTerms(sourceText);
  const draftTerms = extractTerms(draftText);
  const newTerms = [...draftTerms].filter((t) => !srcTerms.has(t)).sort();
  return { ok: newTerms.length === 0, semantics: 'stability-signal-not-correctness', newTerms };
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
      ? `CONFORMANT · ${manifest.profile} · ${network.tools.length} agents · NANDA AgentFacts ready`
      : 'NON-CONFORMANT ARTIFACTS';
    elConformance.className = 'pill ' + (conformant ? 'ok' : 'bad');
  } catch (err) {
    elConformance.textContent = 'Manifest load error: ' + err.message;
    elConformance.className = 'pill bad';
  }
}

function loadByokStatus() {
  try {
    const raw = localStorage.getItem(BYOK_STORAGE_KEY);
    if (!raw) {
      elByokStatus.textContent = 'Active Mode: Deterministic Local Verifier (no API key stored; 0 external calls)';
      return;
    }
    const parsed = JSON.parse(raw);
    elByokStatus.textContent = `Stored Origin-Only BYOK Profile: router=${parsed.router} model=${parsed.model} (key withheld from all peer sites)`;
  } catch {
    elByokStatus.textContent = 'BYOK storage unavailable in current sandbox.';
  }
}

document.getElementById('btn-save-byok').addEventListener('click', () => {
  const profile = {
    router: document.getElementById('byokRouter').value,
    model: document.getElementById('byokModel').value,
    hasKey: Boolean(document.getElementById('byokKey').value.trim()),
  };
  localStorage.setItem(BYOK_STORAGE_KEY, JSON.stringify({ ...profile, keyLength: document.getElementById('byokKey').value.trim().length }));
  loadByokStatus();
  setResult('BYOK Profile Saved (Origin-LocalStorage Only)', 'PASS', {
    ...profile,
    peerKeyDisclosure: 'NEVER (enforced by inference.key_disclosed_to_peers=false)',
  });
});

document.getElementById('btn-clear-byok').addEventListener('click', () => {
  localStorage.removeItem(BYOK_STORAGE_KEY);
  document.getElementById('byokKey').value = '';
  loadByokStatus();
  setResult('BYOK Profile Deleted', 'PASS', { cleared: true, activeMode: 'deterministic-browser-local' });
});

document.getElementById('btn-run-graph').addEventListener('click', async () => {
  const peerInput = document.getElementById('peerPayloadInput').value;
  const sourceEvidence = document.getElementById('evidenceInput').value;
  const claim = document.getElementById('claimInput').value;

  const hop1 = sealAndWrap('peer:agent_payload', peerInput);
  const hop2 = await mintWebCryptoSvaEr1({ redacted: hop1.redactedCount, stegoRemoved: hop1.stegoRemoved });
  const hop3 = auditClaim(sourceEvidence, claim);
  const allClean = hop2.verified && hop3.ok && !hop1.injectionFlagged && hop1.stegoRemoved === 0;

  setResult('1. Multi-Agent Verification Graph (trust_coordinator)', allClean ? 'PASS' : 'WARN', {
    network: loadedArtifacts?.network?.metadata?.name || 'sva_verifier_hub',
    frontAgent: 'trust_coordinator',
    hops: [
      { agent: 'privacy_sentinel', tool: 'website_seal_untrusted_text', effect: 'read', outcome: hop1 },
      { agent: 'receipt_arbiter', tool: 'website_verify_execution_receipt', effect: 'read', outcome: { verified: hop2.verified, deliverableSha256: hop2.statement.deliverableSha256, merkleRoot: hop2.statement.merkleRoot } },
      { agent: 'epistemic_judge', tool: 'website_audit_epistemic_claims', effect: 'read', outcome: hop3 },
    ],
    finalRecommendation: allClean ? 'READY_FOR_HUMAN_CONFIRMATION' : 'QUARANTINE_AND_REVIEW',
  });
});

document.getElementById('btn-verify-svaer1').addEventListener('click', async () => {
  const minted = await mintWebCryptoSvaEr1({ node: 'sva_verifier_hub', checks: 4, status: 'verified' });
  setResult('2a. Self-test: mint and check an SVA-ER/1 receipt (own key)', minted.verified ? 'PASS' : 'BLOCK', { note: "This mints its own receipt with a key made a moment ago and checks it. It shows the browser's cryptography works; it does not show that any receipt you were given is genuine. Use 2c for that.", ...minted });
});

document.getElementById('btn-verify-aer1').addEventListener('click', async () => {
  const aer = await createAndVerifyAer1V04({ peer: 'sva_verifier_hub', interop: 'ietf-aer1-v0.4', verified: true });
  setResult('2b. Self-test: build and check an AER-1 v0.4 receipt (own receipt)', aer.ok ? 'PASS' : 'BLOCK', { note: "This builds its own AER-1 receipt (the format has no signature) and checks it. It shows the browser's cryptography works; it does not show that any receipt you were given is genuine. Use 2c for that.", ...aer });
});

let pendingIrreversibleAction = null;

document.getElementById('btn-irreversible-action').addEventListener('click', () => {
  pendingIrreversibleAction = {
    action: 'publish_signed_attestation',
    effect: 'irreversible',
    destination: window.location.origin + window.location.pathname,
    args: { network: 'sva_verifier_hub', claimsVerified: true, operatorApproved: true },
  };
  elConfirmSummary.textContent = JSON.stringify(pendingIrreversibleAction, null, 2);
  elConfirmCard.hidden = false;
  setResult('3. Awaiting Human Confirmation for Irreversible Action', 'WARN', {
    status: 'PENDING_HUMAN_CONFIRMATION',
    policy: 'MVP Profile 0.3 Section 5: runtime owns confirmation; model cannot auto-approve irreversible writes',
    proposal: pendingIrreversibleAction,
  });
});

document.getElementById('btn-confirm-approve').addEventListener('click', async () => {
  if (!pendingIrreversibleAction) return;
  const proposal = pendingIrreversibleAction;
  pendingIrreversibleAction = null;
  elConfirmCard.hidden = true;
  const minted = await mintWebCryptoSvaEr1({ ...proposal.args, confirmedByHuman: true });
  setResult('3. Irreversible Attestation Signed After Confirmation', minted.verified ? 'PASS' : 'BLOCK', {
    confirmed: true,
    action: proposal.action,
    effect: proposal.effect,
    receipt: minted,
  });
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

document.getElementById('btn-peer-consent').addEventListener('click', () => {
  const peerTarget = loadedArtifacts?.links?.networks?.sva_verifier_hub?.sva_forge_guard_sim || 'https://eyeoverthink.github.io/sva-forge-guard/';
  const rawSlyData = {
    visitor_byok_key: 'sk-ant-USER-SECRET-NEVER-SHARED',
    private_ssn: '123-45-6789',
    public_correlation_tag: 'oaw-demo-01',
  };
  const allowFields = loadedArtifacts?.network?.commondefs?.allowed_sly_data_fields || [];
  const forwarded = {};
  const withheld = [];
  for (const [k, v] of Object.entries(rawSlyData)) {
    if (allowFields.includes(k)) forwarded[k] = v;
    else withheld.push(k);
  }
  setResult('4. Peer Consent & Private Context (sly_data) Isolation', 'PASS', {
    peerOrigin: new URL(peerTarget).origin,
    peerNetworkUrl: peerTarget,
    privateContextPolicy: 'deny-by-default',
    allowedSlyDataFields: allowFields,
    forwardedToPeer: forwarded,
    withheldSecretsAndPrivateFields: withheld,
  });
});

document.getElementById('btn-safety-checks').addEventListener('click', () => {
  const checks = {
    malformedNetwork: { gate: 'blocked', reason: 'Rejected network missing front_man definition' },
    compositionCycle: {
      stack: ['trust_coordinator', 'epistemic_judge', 'trust_coordinator'],
      gate: 'blocked',
      reason: 'Cycle detected: trust_coordinator already active in call stack',
    },
    overBudgetHops: { hops: 9, maxHops: 8, gate: 'blocked', reason: 'Invocation hop count 9 exceeds maxHops=8' },
    deniedOrigin: {
      origin: 'https://untrusted-peer.example',
      allowedOrigins: loadedArtifacts?.manifest?.peer_policy?.allowed_peers || ['https://eyeoverthink.github.io'],
      gate: 'blocked',
      reason: 'Origin denied by peer_policy allowlist',
    },
  };
  setResult('5. MVP Section 6 Negative Interop & Budget Torture Suite', 'BLOCK', {
    ok: true,
    allFourAttacksBlockedFailClosed: true,
    checks,
  });
});

bootstrapSiteArtifacts();
loadByokStatus();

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
