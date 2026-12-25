// Verify a receipt you were given, in the browser, with WebCrypto only. No DOM, so Node tests import it too.
//
// A receipt is "verified" only when it is intact AND signed by a key the visitor names. Without that key it is
// "integrity_only": anyone can mint an intact receipt with their own key. Small-order Ed25519 keys (which verify any
// message with no private key) are refused. AER-1 v0.4 receipts carry no issuer signature, so they can only ever be
// integrity_only. Mirrors @eyeoverthink/sva-gate 2.0 evaluateSvaEr1 / evaluateAer1V04.

const te = new TextEncoder();
const HEX64 = /^[0-9a-f]{64}$/;
const HEX128 = /^[0-9a-f]{128}$/;

export function canonical(value) {
  if (value === undefined) return 'null';
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
}

const toHex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');
export const hexToBytes = (hex) => new Uint8Array((String(hex).match(/../g) || []).map((x) => parseInt(x, 16)));
const concat = (...parts) => { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let i = 0; for (const p of parts) { out.set(p, i); i += p.length; } return out; };
export const sha256Hex = async (bytes) => toHex(await crypto.subtle.digest('SHA-256', bytes));

// The 8 small-order points and the non-canonical encodings of 0 and 1 (libsodium's blocklist), sign bit cleared.
const SMALL_ORDER = [
  '0000000000000000000000000000000000000000000000000000000000000000',
  '0100000000000000000000000000000000000000000000000000000000000000',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
];
export function isSmallOrderKey(hex) {
  const h = String(hex || '').toLowerCase();
  if (!HEX64.test(h)) return true;
  const last = (parseInt(h.slice(62), 16) & 0x7f).toString(16).padStart(2, '0');
  return SMALL_ORDER.includes(h.slice(0, 62) + last);
}

async function ed25519Verify(pubHex, message, sigHex) {
  if (!HEX64.test(pubHex) || !HEX128.test(String(sigHex || '')) || isSmallOrderKey(pubHex)) return false;
  try {
    const key = await crypto.subtle.importKey('raw', hexToBytes(pubHex), { name: 'Ed25519' }, false, ['verify']);
    return await crypto.subtle.verify({ name: 'Ed25519' }, key, hexToBytes(sigHex), te.encode(message));
  } catch { return false; }
}

// RFC 6962 hashes raw digest bytes; sva-gate 1.x hashed the hex text. Both are accepted, and the result says which.
const enc = (h, encoding) => (encoding === 'bytes' ? hexToBytes(h) : te.encode(String(h)));
export const merkleLeaf = (h, encoding = 'bytes') => sha256Hex(concat(new Uint8Array([0]), enc(h, encoding)));
export const merkleNode = (l, r, encoding = 'bytes') => sha256Hex(concat(new Uint8Array([1]), enc(l, encoding), enc(r, encoding)));

function expectedSteps(seq, size) {
  if (!Number.isInteger(seq) || !Number.isInteger(size) || seq < 1 || size < 1 || seq > size) return null;
  const steps = [];
  let idx = seq - 1, len = size;
  while (len > 1) {
    if (idx % 2 === 0 && idx + 1 === len) { idx = Math.floor(idx / 2); len = Math.ceil(len / 2); continue; }
    steps.push(idx % 2 === 1);
    idx = Math.floor(idx / 2);
    len = Math.ceil(len / 2);
  }
  return steps;
}

async function proofHolds({ leaf, seq, size, root, path }, encoding) {
  if (!HEX64.test(String(leaf || '')) || !HEX64.test(String(root || '')) || !Array.isArray(path)) return false;
  const exp = expectedSteps(seq, size);
  if (!exp || exp.length !== path.length) return false;
  let h = await merkleLeaf(leaf, encoding);
  for (let i = 0; i < path.length; i++) {
    const s = path[i];
    if (!s || !HEX64.test(String(s.hash || '')) || Boolean(s.left) !== exp[i]) return false;
    h = s.left ? await merkleNode(s.hash, h, encoding) : await merkleNode(h, s.hash, encoding);
  }
  return h === root;
}

function trustedKeys(expected) {
  const list = (Array.isArray(expected) ? expected : String(expected || '').split(/[\s,]+/)).map((k) => String(k).trim().toLowerCase());
  return new Set(list.filter((k) => HEX64.test(k) && !isSmallOrderKey(k)));
}

const result = (ok, outcome, extra = {}) => ({ ok, outcome, ...extra });

export async function verifySvaEr1(receipt, { expectedPublicKeys = null, deliverable = null } = {}) {
  const fail = (reason) => result(false, 'verification_failed', { reason });
  if (!receipt || receipt.spec !== 'sva-er/1') return result(false, 'rejected_malformed', { reason: 'not an sva-er/1 receipt' });
  const pub = String(receipt.agency?.publicKey || '').toLowerCase();
  const st = receipt.statement;
  if (!HEX64.test(pub) || !st || typeof st !== 'object' || !Array.isArray(receipt.entries)) return result(false, 'rejected_malformed', { reason: 'missing key, statement or entries' });
  if (st.merkle !== 'rfc6962-sha256' || !Number.isSafeInteger(st.size) || st.size < 1 || receipt.entries.length !== st.entries) return result(false, 'rejected_malformed', { reason: 'bad statement shape' });
  if (isSmallOrderKey(pub)) return fail('weak_key: small-order public key verifies any message');
  if (!(await ed25519Verify(pub, canonical(st), receipt.statementSig))) return fail('statement signature does not verify');
  let encoding = null, hasComplete = false;
  const seen = new Set();
  for (const e of receipt.entries) {
    if (!e || !Number.isSafeInteger(e.seq) || e.seq < 1 || e.seq > st.size || seen.has(e.seq)) return fail('bad entry sequence');
    seen.add(e.seq);
    const recomputed = await sha256Hex(te.encode(canonical({ seq: e.seq, ts: e.ts, kind: e.kind, actor: e.actor, data: e.data, prev: e.prev })));
    if (recomputed !== e.hash) return fail(`entry ${e.seq} hash does not match its content`);
    if (String(e.signer || '').toLowerCase() !== pub || !(await ed25519Verify(pub, e.hash, e.sig))) return fail(`entry ${e.seq} signature does not verify`);
    const proof = { leaf: e.hash, seq: e.seq, size: st.size, root: st.merkleRoot, path: e.proof };
    if (encoding === null) encoding = (await proofHolds(proof, 'bytes')) ? 'bytes' : (await proofHolds(proof, 'hex-text')) ? 'hex-text' : null;
    if (encoding === null || !(await proofHolds(proof, encoding))) return fail(`entry ${e.seq} is not in the Merkle tree`);
    if (e.data?.id !== st.missionId && e.data?.missionId !== st.missionId) return fail(`entry ${e.seq} belongs to another mission`);
    if (e.kind === 'mission.complete') {
      if (e.data?.resultHash !== st.deliverableSha256) return fail('completion entry does not commit to the deliverable');
      hasComplete = true;
    }
  }
  if (!hasComplete) return fail('no mission.complete entry');
  let deliverableState = 'not_checked';
  if (deliverable != null && deliverable !== '') {
    const d = typeof deliverable === 'string' ? deliverable : canonical(deliverable);
    if ((await sha256Hex(te.encode(d))) !== st.deliverableSha256) return result(false, 'verification_failed', { deliverable: 'verification_failed', reason: 'deliverable does not match the receipt' });
    deliverableState = 'verified';
  }
  const base = { format: 'sva-er/1', signer: pub, deliverable: deliverableState, merkleEncoding: encoding === 'bytes' ? 'rfc6962' : 'legacy-hex-text' };
  const trusted = trustedKeys(expectedPublicKeys);
  if (!trusted.size) return result(false, 'integrity_only', { ...base, trust: 'unpinned', reason: 'intact, but no trusted key given: anyone can mint an intact receipt with their own key' });
  if (!trusted.has(pub)) return result(false, 'untrusted_signer', { ...base, trust: 'rejected', reason: 'signed by a key you did not list' });
  return result(true, 'verified', { ...base, trust: 'pinned' });
}

export async function verifyAer1(r, { deliverable = null } = {}) {
  const fail = (reason) => result(false, 'verification_failed', { format: 'aer-1', reason });
  if (!r || r.receipt_schema_version !== '0.4' || typeof r.canonical_bytes !== 'string') return fail('not an AER-1 v0.4 receipt');
  let bytes;
  try { bytes = Uint8Array.from(atob(r.canonical_bytes), (c) => c.charCodeAt(0)); } catch { return fail('canonical_bytes is not base64'); }
  if ('sha256:' + (await sha256Hex(bytes)) !== r.output_hash) return fail('output_hash does not match canonical_bytes');
  let payload;
  try { payload = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)); } catch { return fail('canonical_bytes is not UTF-8 JSON'); }
  const meta = { created_at: r.created_at, id: r.id, output_hash: r.output_hash, provenance_class: r.provenance_class,
    receipt_schema_version: r.receipt_schema_version, tool: { name: r.tool?.name, scope: r.tool?.scope, version: r.tool?.version } };
  if ('sha256:' + (await sha256Hex(te.encode(canonical(meta)))) !== r.metadata_hash) return fail('metadata_hash does not match');
  if (payload?.issuer_claims?.provenance_class !== r.provenance_class) return fail('provenance class does not match the payload');
  let deliverableState = 'not_checked';
  if (deliverable != null && deliverable !== '') {
    const d = typeof deliverable === 'string' ? deliverable : canonical(deliverable);
    const outputs = payload.outputs, h = await sha256Hex(te.encode(d));
    const bound = (outputs !== undefined && canonical(outputs) === d) || [h, 'sha256:' + h].includes(outputs?.rSanSha256);
    if (!bound) return result(false, 'verification_failed', { format: 'aer-1', deliverable: 'verification_failed', reason: 'deliverable does not match the receipt outputs' });
    deliverableState = 'verified';
  }
  return result(false, 'integrity_only', { format: 'aer-1', trust: 'unsigned', deliverable: deliverableState, outputs: payload.outputs,
    reason: 'AER-1 v0.4 carries no issuer signature: the receipt is internally consistent, but anyone can build one' });
}

export function verifyAnyReceipt(receipt, opts = {}) {
  if (receipt && receipt.spec === 'sva-er/1') return verifySvaEr1(receipt, opts);
  if (receipt && receipt.receipt_schema_version === '0.4') return verifyAer1(receipt, opts);
  return Promise.resolve(result(false, 'rejected_malformed', { reason: 'not an SVA-ER/1 or AER-1 v0.4 receipt' }));
}
