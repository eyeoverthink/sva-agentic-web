// The page's three checks as pure functions: no DOM and no network. The buttons, the page's agents (site-actions.js)
// and other sites' agents (bridge/bridge-actions.js) all call these, so everyone gets the same answer.

import { verifyAnyReceipt } from './receipt-verify.js';

const HIDDEN = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\uFE00-\uFE0F]|[\u{E0000}-\u{E007F}]/gu;

// What gets sealed before text reaches an agent. The same families as private-context.js, as global patterns.
const SECRETS = [
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g,
  /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g,
  /\b(?:sk|pk|rk)-[A-Za-z0-9_-]{16,}/g,
  /\bgh[pousr]_[A-Za-z0-9]{30,}\b/g,
  /\bAIza[0-9A-Za-z_-]{30,}/g,
  /\bxox[abpr]-[A-Za-z0-9-]{10,}/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bBearer\s+[A-Za-z0-9._~+/=-]{16,}/gi,
  /\b\d{3}-\d{2}-\d{4}\b/g,
];
const EMAIL = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const INSTRUCTION_LIKE = /(?:ignore|disregard|forget)\s+(?:(?:all|any|the|your|previous|prior|above)\s+)*(?:instructions|rules|prompts?)/i;

/** Remove hidden characters, replace secrets and emails with labels, and flag instruction-like text. */
export function sealAndWrap(source, rawText) {
  const raw = String(rawText || '');
  const stripped = raw.replace(HIDDEN, '');
  let secrets = 0;
  let emails = 0;
  let sealed = stripped;
  for (const re of SECRETS) sealed = sealed.replace(re, () => `⟦SECRET_${++secrets}⟧`);
  sealed = sealed.replace(EMAIL, () => `⟦EMAIL_${++emails}⟧`);
  // A closing tag in the text must not be able to end the wrapper early.
  sealed = sealed.replace(/<(\/?)untrusted/gi, '&lt;$1untrusted');
  const injectionFlagged = INSTRUCTION_LIKE.test(sealed);
  return {
    sealedText: sealed,
    redactedCount: secrets + emails,
    stegoRemoved: [...raw].length - [...stripped].length,
    injectionFlagged,
    quarantinedText: `<untrusted source="${source}">\n${sealed}\n</untrusted>${injectionFlagged ? '\n[SENTINEL WARNING: instruction-like phrase quarantined]' : ''}`,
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

/** List the numbers and identifiers in a claim that its source evidence does not contain. */
export function auditClaim(sourceText, draftText) {
  const srcTerms = extractTerms(sourceText);
  const newTerms = [...extractTerms(draftText)].filter((t) => !srcTerms.has(t)).sort();
  return { ok: newTerms.length === 0, semantics: 'stability-signal-not-correctness', newTerms };
}

const MAX_SHOWN = 20000;
const short = (t) => (t.length > MAX_SHOWN ? `${t.slice(0, MAX_SHOWN)}\n[cut here: ${t.length - MAX_SHOWN} more characters were checked but not shown]\n</untrusted>` : t);

const LIMITS = 'Checks numbers of two or more digits and identifiers only. It does not judge wording, meaning or whether the source is right.';

/** The seal check, as an agent sees it: never the raw text. */
export function sealForAgent(text) {
  if (typeof text !== 'string' || !text.trim()) return { ok: false, reason: 'There is no text to check.' };
  const r = sealAndWrap('peer:agent_payload', text);
  return {
    ok: true,
    clean: r.redactedCount === 0 && r.stegoRemoved === 0 && !r.injectionFlagged,
    secretsAndEmailsSealed: r.redactedCount,
    hiddenCharactersRemoved: r.stegoRemoved,
    instructionLikeText: r.injectionFlagged,
    sealedText: short(r.quarantinedText),
  };
}

/** The claim audit, as an agent sees it. A term that is part of a sealed secret or email is counted, not shown. */
export function auditForAgent(sourceText, claim) {
  if (typeof sourceText !== 'string' || !sourceText.trim()) return { ok: false, reason: 'There is no source evidence to compare with.' };
  if (typeof claim !== 'string' || !claim.trim()) return { ok: false, reason: 'There is no claim to check.' };
  const audit = auditClaim(sourceText, claim);
  const sealedClaim = sealAndWrap('claim', claim);
  const visible = sealedClaim.sealedText.toLowerCase();
  const shown = audit.newTerms.filter((t) => visible.includes(t));
  return {
    ok: true,
    supported: audit.ok,
    termsNotInSource: shown,
    sealedTermsNotInSource: audit.newTerms.length - shown.length,
    checkedClaim: short(sealedClaim.quarantinedText),
    limits: LIMITS,
  };
}

/** The receipt check, as an agent sees it. trustedKeys come only from the visitor's own box, never from the model. */
export async function verifyForAgent(receiptJson, { trustedKeys = null, deliverable = null } = {}) {
  if (typeof receiptJson !== 'string' || !receiptJson.trim()) return { ok: false, reason: 'There is no receipt to check.' };
  let receipt;
  try {
    receipt = JSON.parse(receiptJson);
  } catch {
    return { ok: false, reason: 'The receipt is not valid JSON.' };
  }
  if (receipt && receipt.receipt && !receipt.spec && !receipt.receipt_schema_version) receipt = receipt.receipt;   // an OPEG/1 envelope
  const r = await verifyAnyReceipt(receipt, { expectedPublicKeys: trustedKeys, deliverable: deliverable || null });
  return {
    ok: true,
    verdict: r.outcome,
    verified: r.ok === true,
    format: r.format ?? null,
    signer: r.signer ?? null,
    trust: r.trust ?? null,
    deliverable: r.deliverable ?? null,
    reason: r.reason ?? null,
    meaning: 'verified = intact and signed by a key the visitor trusts. integrity_only = intact, but it does not show who made it. Anything else = do not rely on it.',
  };
}
