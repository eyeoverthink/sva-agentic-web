// Private context (sly_data) filter: MVP Profile 0.3 Section 5. Deny by default across origins.
//
// This file is kept byte-identical at src/private-context.js (used by Node and the MCP package) and
// docs/verifier/private-context.js (used by the page). test/private-context.test.js checks that they match.
//
// A field crosses only when all of these hold:
//   - it is named in allowedFields;
//   - its name, and every name nested inside it, looks like ordinary data rather than a credential;
//   - no string inside it matches a secret pattern (API keys, tokens, private keys, JWTs, SSNs);
//   - it is plain data (strings, finite numbers, booleans, null, arrays, plain objects), not too deep and
//     without cycles.
// The result is built on null-prototype objects, and __proto__, constructor and prototype never cross.

const SENSITIVE_NAME = /key|token|secret|pass|pwd|auth|bearer|cookie|session|credential|ssn|private/i;
const RESERVED_NAMES = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_DEPTH = 16;

// Secret patterns, after @eyeoverthink/sva-gate's membrane detectors, plus US SSNs.
const SECRET_VALUE_PATTERNS = [
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
  /\b(?:sk|pk|rk)-[A-Za-z0-9_-]{16,}/,
  /\bgh[pousr]_[A-Za-z0-9]{30,}\b/,
  /\bAIza[0-9A-Za-z_-]{30,}\b/,
  /\bxox[abpr]-[A-Za-z0-9-]{10,}\b/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/,
  /\bBearer\s+[A-Za-z0-9._~+/=-]{16,}/i,
  /\b(?:password|passwd|passcode|secret|api[_-]?key|token)\s*(?:is|[:=])\s*["']?[^\s"',;]{4,}/i,
  /\b\d{3}-\d{2}-\d{4}\b/,
];

function isPlainObject(v) {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

function nameProblem(name) {
  if (RESERVED_NAMES.has(name)) return `reserved name "${name}"`;
  if (SENSITIVE_NAME.test(name)) return `sensitive name "${name}"`;
  return null;
}

// Returns { value } with a null-prototype copy, or { problem } describing why the value can't cross.
function copyIfSafe(value, path, depth, seen) {
  if (value === null || typeof value === 'boolean') return { value };
  if (typeof value === 'number') return Number.isFinite(value) ? { value } : { problem: `${path} is not a finite number` };
  if (typeof value === 'string') {
    return SECRET_VALUE_PATTERNS.some((re) => re.test(value)) ? { problem: `${path} looks like a secret` } : { value };
  }
  if (typeof value !== 'object') return { problem: `${path} is not plain data` };
  if (depth >= MAX_DEPTH) return { problem: `${path} is nested too deeply` };
  if (seen.has(value)) return { problem: `${path} refers back to itself` };
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      const out = [];
      for (let i = 0; i < value.length; i++) {
        const r = copyIfSafe(value[i], `${path}[${i}]`, depth + 1, seen);
        if (r.problem) return r;
        out.push(r.value);
      }
      return { value: out };
    }
    if (!isPlainObject(value)) return { problem: `${path} is not plain data` };
    const out = Object.create(null);
    for (const name of Reflect.ownKeys(value)) {
      if (typeof name !== 'string') return { problem: `${path} has a symbol key` };
      const bad = nameProblem(name);
      if (bad) return { problem: `${path}.${name}: ${bad}` };
      const r = copyIfSafe(value[name], `${path}.${name}`, depth + 1, seen);
      if (r.problem) return r;
      out[name] = r.value;
    }
    return { value: out };
  } finally {
    seen.delete(value);
  }
}

export function filterPrivateContext(slyData = {}, allowedFields = []) {
  const forwarded = Object.create(null);
  const withheld = [];
  const reasons = Object.create(null);
  if (!isPlainObject(slyData)) return { forwarded, withheld, reasons };
  const allow = new Set(Array.isArray(allowedFields) ? allowedFields.filter((f) => typeof f === 'string') : []);

  for (const name of Object.keys(slyData)) {
    const withhold = (why) => { withheld.push(name); reasons[name] = why; };
    const bad = nameProblem(name);
    if (bad) { withhold(bad); continue; }
    if (!allow.has(name)) { withhold('not in allowed_sly_data_fields'); continue; }
    const r = copyIfSafe(slyData[name], name, 0, new Set());
    if (r.problem) { withhold(r.problem); continue; }
    forwarded[name] = r.value;
  }
  return { forwarded, withheld, reasons };
}
