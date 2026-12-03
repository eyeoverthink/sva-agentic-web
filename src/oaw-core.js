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
 * MVP Profile 0.3 Section 3.1 / 3.2: Enforce bounded depth, bounded hops, origin policy, and cycle detection.
 */
export function evaluateNavigationGuard({
  origin,
  allowedOrigins = ['https://eyeoverthink.github.io'],
  consented = false,
  depth = 1,
  hops = 1,
  maxDepth = 3,
  maxHops = 8,
  visitedStack = [],
  nextAgent = null,
} = {}) {
  if (origin && !allowedOrigins.includes(origin)) {
    return { ok: false, gate: 'blocked', reason: `Origin denied by peer_policy: ${origin}` };
  }
  if (origin && !consented) {
    return { ok: false, gate: 'blocked', reason: `Explicit user consent required before contacting ${origin}` };
  }
  if (depth > maxDepth) {
    return { ok: false, gate: 'blocked', reason: `Composition depth ${depth} exceeds maxDepth=${maxDepth}` };
  }
  if (hops > maxHops) {
    return { ok: false, gate: 'blocked', reason: `Invocation hop count ${hops} exceeds maxHops=${maxHops}` };
  }
  if (nextAgent && visitedStack.includes(nextAgent)) {
    return { ok: false, gate: 'blocked', reason: `Composition cycle detected involving agent "${nextAgent}"` };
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

/**
 * Verify an OPEG/1 execution envelope carrying an SVA-ER/1 or IETF AER-1 v0.4 receipt fail-closed.
 */
export function verifyAgentReceipt({ opegEnvelope, deliverableText = null } = {}) {
  if (!opegEnvelope || typeof opegEnvelope !== 'object') {
    return { ok: false, gate: 'blocked', reason: 'Missing OPEG/1 envelope' };
  }
  const res = evaluateOpeg1(opegEnvelope);
  if (res.ok && deliverableText) {
    const d = verifyAnyReceipt(opegEnvelope.receipt, { deliverable: deliverableText });
    if (!d.ok || (opegEnvelope.receiptFormat !== 'aer-1' && d.deliverable !== 'verified')) {
      return { ok: false, gate: 'blocked', receiptFormat: res.receiptFormat, reason: 'Deliverable digest mismatch' };
    }
  }
  return res;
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
    deliverable: minted.deliverable,
    deliverableSha256: minted.receipt.statement.deliverableSha256,
    merkleRoot: minted.receipt.statement.merkleRoot,
    opegEnvelope: minted.opegEnvelope,
  };
}
