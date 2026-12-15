// Core Node.js Open Agentic Web MVP Profile 0.3 conformance, budget/consent guard,
// private-context filtering (sly_data), and @eyeoverthink/sva-gate verification engine.

import fs from 'node:fs';
import path from 'node:path';
import {
  JEV_SEMANTICS,
  StreamSealGuard,
  evaluateOpeg1,
  evaluateSvaJev1,
  generateEd25519Keypair,
  keypairFromSeedHex,
  mintSvaEr1,
  scanInjection,
  sha256Hex,
  stripHidden,
  canonical,
  verifyAnyReceipt,
  wrapUntrusted,
} from '@eyeoverthink/sva-gate';

const VALID_EFFECTS = new Set(['read', 'write', 'irreversible']);

/**
 * Validate a published Open Agentic Web MVP Profile 0.3 static site directory (e.g., docs/).
 */
export function validateOpenAgenticSite(docsDir) {
  const errors = [];
  const manifestPath = path.join(docsDir, 'agent-manifest.json');
  const linksPath = path.join(docsDir, 'links.json');
  const cardPath = path.join(docsDir, '.well-known', 'agent-card.json');
  const nojekyllPath = path.join(docsDir, '.nojekyll');

  if (!fs.existsSync(nojekyllPath)) errors.push('Missing .nojekyll (needed so GitHub Pages serves .well-known/agent-card.json)');
  if (!fs.existsSync(manifestPath)) {
    errors.push('Missing agent-manifest.json');
    return { ok: false, errors };
  }
  if (!fs.existsSync(linksPath)) errors.push('Missing links.json');
  if (!fs.existsSync(cardPath)) errors.push('Missing .well-known/agent-card.json');

  let manifest;
  try {
    manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  } catch (e) {
    return { ok: false, errors: [`Invalid JSON in agent-manifest.json: ${e.message}`] };
  }

  if (manifest.profile !== 'worldwide-agentic-web-mvp-0.3') {
    errors.push(`Unexpected profile=${manifest.profile} (expected worldwide-agentic-web-mvp-0.3)`);
  }
  if (!manifest.inference || manifest.inference.key_disclosed_to_peers !== false) {
    errors.push('inference.key_disclosed_to_peers MUST be false');
  }
  if (!manifest.peer_policy || manifest.peer_policy.consent_required !== true || manifest.peer_policy.default_private_context_policy !== 'deny-all') {
    errors.push('peer_policy must require consent and default_private_context_policy="deny-all"');
  }

  const tools = manifest.actions?.agentTools || [];
  if (!Array.isArray(tools) || tools.length === 0) {
    errors.push('actions.agentTools must be a non-empty array');
  } else {
    for (const t of tools) {
      if (!t?.name || !VALID_EFFECTS.has(t.effect)) {
        errors.push(`Invalid agentTool effect for ${t?.name || '?'}: ${t?.effect}`);
      }
    }
  }

  const networks = manifest.networks || [];
  if (!Array.isArray(networks) || networks.length === 0) {
    errors.push('networks[] must declare at least one network');
  } else {
    for (const net of networks) {
      if (!net?.name || !net?.front_man || !net?.hocon) {
        errors.push(`Malformed network manifest entry: ${JSON.stringify(net)}`);
        continue;
      }
      const netFile = path.resolve(docsDir, net.hocon);
      if (!fs.existsSync(netFile)) {
        errors.push(`Network file missing: ${net.hocon}`);
        continue;
      }
      let netDoc;
      try {
        netDoc = JSON.parse(fs.readFileSync(netFile, 'utf8'));
      } catch (e) {
        errors.push(`Malformed JSON in ${net.hocon}: ${e.message}`);
        continue;
      }
      if (netDoc.commondefs?.private_context_policy !== 'deny-by-default') {
        errors.push(`${net.hocon}: commondefs.private_context_policy must be deny-by-default`);
      }
      const agentList = netDoc.tools || [];
      const seenNames = new Set();
      for (const ag of agentList) {
        if (!ag?.name) errors.push(`${net.hocon}: agent missing name`);
        else if (seenNames.has(ag.name)) errors.push(`${net.hocon}: duplicate agent name ${ag.name}`);
        else seenNames.add(ag.name);
      }
      if (!seenNames.has(net.front_man)) {
        errors.push(`${net.hocon}: front_man "${net.front_man}" not found in tools[]`);
      }
    }
  }

  return {
    ok: errors.length === 0,
    profile: manifest.profile,
    networksCount: networks.length,
    agentToolsCount: tools.length,
    errors,
  };
}

/**
 * MVP Profile 0.3 Section 5: Private context (sly_data) is deny-by-default across origins.
 * Only explicitly named fields may cross; BYOK keys are unconditionally blocked.
 */
export function filterPrivateContext(slyData = {}, allowedFields = []) {
  const allow = new Set((allowedFields || []).filter((f) => !/key|token|secret|password/i.test(f)));
  const forwarded = {};
  const withheld = [];
  for (const [k, v] of Object.entries(slyData || {})) {
    if (allow.has(k)) forwarded[k] = v;
    else withheld.push(k);
  }
  return { forwarded, withheld };
}

/**
 * MVP Profile 0.3 Section 3.1 / 3.2: bounded depth, bounded hops, bounded time, origin policy, consent and
 * cycle detection. Fails closed: a missing or malformed input is blocked, never skipped.
 *
 * Limits come from `policy` (the manifest's peer_policy) when it is given; a missing or bad limit there is
 * blocked too. Without `policy`, the explicit arguments (or their defaults) are used.
 */
export function evaluateNavigationGuard({
  origin,
  allowedOrigins = ['https://eyeoverthink.github.io'],
  consented = false,
  depth = 1,
  hops = 1,
  elapsedMs = 0,
  maxDepth = 3,
  maxHops = 8,
  maxElapsedMs = null,
  visitedStack = [],
  nextAgent = null,
  policy = null,
} = {}) {
  const block = (reason) => ({ ok: false, gate: 'blocked', reason });
  const isCount = (n) => Number.isInteger(n) && n >= 0;

  if (policy !== null && policy !== undefined) {
    if (typeof policy !== 'object' || Array.isArray(policy)) return block('peer_policy must be an object');
    allowedOrigins = policy.allowed_peers;
    maxDepth = policy.max_composition_depth;
    maxHops = policy.max_hops;
    maxElapsedMs = policy.max_elapsed_ms;
    if (!isCount(maxElapsedMs)) return block('peer_policy.max_elapsed_ms must be a non-negative integer');
  }
  if (!Array.isArray(allowedOrigins)) return block('Allowed origins must be a list');
  if (!isCount(maxDepth)) return block('maxDepth must be a non-negative integer');
  if (!isCount(maxHops)) return block('maxHops must be a non-negative integer');
  if (maxElapsedMs !== null && maxElapsedMs !== undefined && !isCount(maxElapsedMs)) {
    return block('maxElapsedMs must be a non-negative integer');
  }

  if (typeof origin !== 'string' || !origin) return block('Origin is required');
  let peerOrigin;
  try {
    peerOrigin = new URL(origin).origin;
  } catch {
    return block(`Origin is not a valid URL: ${origin}`);
  }
  if (peerOrigin === 'null') return block(`Origin is not a valid URL: ${origin}`);
  const allowed = new Set();
  for (const a of allowedOrigins) {
    try {
      const o = new URL(String(a)).origin;
      if (o !== 'null') allowed.add(o);
    } catch { /* an unparsable entry allows nothing */ }
  }
  if (!allowed.has(peerOrigin)) return block(`Origin denied by peer_policy: ${peerOrigin}`);
  if (consented !== true) return block(`Explicit user consent required before contacting ${peerOrigin}`);

  if (!isCount(depth)) return block(`Composition depth must be a non-negative integer, got ${String(depth)}`);
  if (depth > maxDepth) return block(`Composition depth ${depth} exceeds maxDepth=${maxDepth}`);
  if (!isCount(hops)) return block(`Invocation hop count must be a non-negative integer, got ${String(hops)}`);
  if (hops > maxHops) return block(`Invocation hop count ${hops} exceeds maxHops=${maxHops}`);
  if (maxElapsedMs !== null && maxElapsedMs !== undefined) {
    if (typeof elapsedMs !== 'number' || !Number.isFinite(elapsedMs) || elapsedMs < 0) {
      return block(`Elapsed time must be a non-negative number of ms, got ${String(elapsedMs)}`);
    }
    if (elapsedMs > maxElapsedMs) return block(`Elapsed time ${elapsedMs} ms exceeds maxElapsedMs=${maxElapsedMs}`);
  }

  if (!Array.isArray(visitedStack) || !visitedStack.every((a) => typeof a === 'string' && a)) {
    return block('visitedStack must be a list of agent names');
  }
  const seen = new Set();
  for (const a of visitedStack) {
    if (seen.has(a)) return block(`Composition cycle detected involving agent "${a}"`);
    seen.add(a);
  }
  if (nextAgent !== null && nextAgent !== undefined) {
    if (typeof nextAgent !== 'string' || !nextAgent) return block('nextAgent must be an agent name');
    if (seen.has(nextAgent)) return block(`Composition cycle detected involving agent "${nextAgent}"`);
  }
  return { ok: true, gate: 'pass' };
}

/**
 * Seal untrusted peer payload across token boundaries, strip hidden stego, and wrap in <untrusted>.
 */
export function sealPeerPayload({ source = 'peer:unknown', text, chunkSize = 10 } = {}) {
  if (typeof text !== 'string' || !text.length) {
    return { ok: false, reason: 'text must be a non-empty string' };
  }
  const size = Number.isInteger(chunkSize) && chunkSize >= 1 ? chunkSize : 10;
  const cleaned = stripHidden(text);
  const stegoRemoved = [...text].length - [...cleaned].length;
  const injection = scanInjection(text);

  const guard = new StreamSealGuard({ mode: 'seal' });
  let sealed = '';
  for (let i = 0; i < cleaned.length; i += size) sealed += guard.push(cleaned.slice(i, i + size));
  sealed += guard.flush();

  const audit = guard.session.audit(sealed);
  const wrapped = wrapUntrusted(source, sealed);

  return {
    ok: audit.clean,
    source,
    redactedCount: guard.session.size,
    stegoRemoved,
    injection,
    sealedText: sealed,
    quarantinedText: wrapped.text,
    auditClean: audit.clean,
  };
}

// The 8 small-order Ed25519 points and the non-canonical encodings of 0 and 1 (libsodium's blocklist), sign bit
// cleared. With such a key, R = identity and S = 0 verify any message, and node:crypto does not refuse it.
const SMALL_ORDER = new Set([
  '0000000000000000000000000000000000000000000000000000000000000000',
  '0100000000000000000000000000000000000000000000000000000000000000',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
]);
export function isSmallOrderKey(hex) {
  const h = String(hex || '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(h)) return true;
  return SMALL_ORDER.has(h.slice(0, 62) + (parseInt(h.slice(62), 16) & 0x7f).toString(16).padStart(2, '0'));
}

function trustedKeys(expectedPublicKeys) {
  if (expectedPublicKeys == null) return null;
  const list = Array.isArray(expectedPublicKeys) ? expectedPublicKeys : [expectedPublicKeys];
  return new Set(list.map((k) => String(k).toLowerCase()).filter((k) => /^[0-9a-f]{64}$/.test(k) && !isSmallOrderKey(k)));
}

// Does the deliverable belong to this receipt? SVA-ER/1 commits to its SHA-256; AER-1 to its outputs.
function deliverableMatches(fmt, receipt, deliverableText) {
  if (fmt === 'aer-1') {
    let outputs;
    try { outputs = JSON.parse(Buffer.from(String(receipt?.canonical_bytes || ''), 'base64').toString('utf8')).outputs; } catch { return false; }
    const h = sha256Hex(deliverableText);
    return (outputs !== undefined && canonical(outputs) === deliverableText) || [h, 'sha256:' + h].includes(outputs?.rSanSha256);
  }
  return sha256Hex(deliverableText) === receipt?.statement?.deliverableSha256;
}

/**
 * Verify an OPEG/1 execution envelope carrying an SVA-ER/1 or IETF AER-1 v0.4 receipt, fail-closed.
 * `pass` requires an intact receipt signed by one of `expectedPublicKeys`. Without them an intact receipt is
 * gate 'integrity_only' (ok: false): anyone can mint an intact receipt with their own key. AER-1 v0.4 carries no
 * issuer signature, so it is never more than integrity_only. `allowUnpinned` accepts any signer (demos only).
 * Enforced here as well as in @eyeoverthink/sva-gate, so it holds on sva-gate 1.x and 2.x.
 */
export function verifyAgentReceipt({ opegEnvelope, deliverableText = null, expectedPublicKeys = null, allowUnpinned = false } = {}) {
  if (!opegEnvelope || typeof opegEnvelope !== 'object') {
    return { ok: false, gate: 'blocked', reason: 'Missing OPEG/1 envelope' };
  }
  const res = evaluateOpeg1(opegEnvelope, { expectedPublicKeys, allowUnpinned });
  if (!res.ok && res.gate !== 'integrity_only') return res;
  const fmt = res.receiptFormat || opegEnvelope.receiptFormat || 'sva-er/1';
  const receipt = opegEnvelope.receipt;
  if (deliverableText != null && !deliverableMatches(fmt, receipt, String(deliverableText))) {
    return { ok: false, gate: 'blocked', receiptFormat: fmt, reason: 'Deliverable digest mismatch' };
  }
  const blocked = (reason) => ({ ok: false, gate: 'blocked', receiptFormat: fmt, reason });
  const integrityOnly = (reason, extra = {}) => ({ ok: false, gate: 'integrity_only', receiptFormat: fmt, reason, ...extra });
  if (fmt === 'aer-1') {
    if (allowUnpinned) return { ...res, ok: true, gate: 'pass', trust: 'unpinned' };
    return integrityOnly('AER-1 v0.4 carries no issuer signature: intact, but anyone can build one', { trust: 'unsigned' });
  }
  const signer = String(receipt?.agency?.publicKey || '').toLowerCase();
  if (isSmallOrderKey(signer)) return blocked('weak_key: small-order public key verifies any message');
  const trusted = trustedKeys(expectedPublicKeys);
  if (trusted) {
    if (!trusted.has(signer)) return { ...blocked('Signed by a key that is not one of expectedPublicKeys'), signer, trust: 'rejected' };
    return { ...res, ok: true, gate: 'pass', signer, trust: 'pinned' };
  }
  if (allowUnpinned) return { ...res, ok: true, gate: 'pass', signer, trust: 'unpinned' };
  return integrityOnly('Intact, but no expectedPublicKeys given: anyone can mint an intact receipt with their own key', { signer, trust: 'unpinned' });
}

/**
 * Audit generated agent summary text against authoritative source evidence using SVA-JEV/1.
 */
export function auditAgentClaim({ sourceText, draftText, quotes = null } = {}) {
  if (typeof sourceText !== 'string' || !sourceText.trim() || typeof draftText !== 'string' || !draftText.trim()) {
    return { ok: false, reason: 'sourceText and draftText are required non-empty strings' };
  }
  const claimTrace = evaluateSvaJev1({
    spec: 'sva-jev/1',
    semantics: JEV_SEMANTICS,
    mode: 'claim_trace',
    ledgerTexts: [sourceText],
    briefText: draftText,
    plantedFakes: [{ id: 'trap-01', verdict: 'contradicted' }],
    allowNewTerms: false,
  });

  let quoteCheck = null;
  if (Array.isArray(quotes) && quotes.length > 0) {
    quoteCheck = evaluateSvaJev1({
      spec: 'sva-jev/1',
      semantics: JEV_SEMANTICS,
      mode: 'quote_check',
      document: sourceText,
      verdicts: quotes,
      declaredMetCount: quotes.filter((q) => q && q.met === true).length,
    });
  }

  const ok = Boolean(claimTrace.ok && (quoteCheck ? quoteCheck.ok : true));
  return {
    ok,
    semantics: JEV_SEMANTICS,
    reason: ok ? 'verified' : (!claimTrace.ok ? claimTrace.reason : quoteCheck.reason),
    newTerms: claimTrace.newTerms || [],
    claimTrace,
    quoteCheck,
  };
}

/**
 * Mint an Ed25519 + RFC 6962 Merkle SVA-ER/1 attestation (invoked only after confirmation on irreversible actions).
 */
export function mintAttestation({ actionName = 'oaw.attest', empiricalData, confirmedByHuman = false, seedHex = null } = {}) {
  if (!confirmedByHuman) {
    return { ok: false, gate: 'blocked', reason: 'Irreversible attestation requires confirmedByHuman=true' };
  }
  if (!empiricalData || typeof empiricalData !== 'object' || Array.isArray(empiricalData)) {
    return { ok: false, gate: 'blocked', reason: 'empiricalData must be a plain JSON object' };
  }
  const kp = seedHex ? keypairFromSeedHex(seedHex) : generateEd25519Keypair();
  const rSan = { actionName, empiricalData, confirmedByHuman: true };
  const missionId = `oaw_${sha256Hex(JSON.stringify(rSan)).slice(0, 10)}`;
  const minted = mintSvaEr1({
    agencyName: 'sva-agentic-web',
    missionId,
    rSan,
    events: [{ kind: 'oaw.site_action', data: { actionName } }],
    clockStatus: 'unattested',
    keypair: kp,
  });
  return {
    ok: true,
    missionId,
    fxId: minted.fxId,
    publicKeyHex: minted.publicKeyHex,   // pin this to verify the attestation later
    deliverable: minted.deliverable,
    deliverableSha256: minted.receipt.statement.deliverableSha256,
    merkleRoot: minted.receipt.statement.merkleRoot,
    opegEnvelope: minted.opegEnvelope,
  };
}
