// Pure ES module (no DOM, no network): the MVP Profile 0.3 Section 3 navigation guard, the network-shape
// check, and the Section 6 negative interop suite that runs real attacks through them. Used by the page's
// button 5 and importable from Node for tests. evaluateNavigationGuard matches src/oaw-core.js; a parity
// test (test/browser-guard.test.js) keeps the two in step.

const DEFAULT_ALLOWED_ORIGINS = ['https://eyeoverthink.github.io'];

/**
 * MVP Profile 0.3 Section 3.1 / 3.2: bounded depth, bounded hops, bounded time, origin policy, consent and
 * cycle detection. Fails closed: a missing or malformed input is blocked, never skipped.
 *
 * Limits come from `policy` (the manifest's peer_policy) when it is given; a missing or bad limit there is
 * blocked too. Without `policy`, the explicit arguments (or their defaults) are used.
 */
export function evaluateNavigationGuard({
  origin,
  allowedOrigins = DEFAULT_ALLOWED_ORIGINS,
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
 * The per-network checks validateOpenAgenticSite makes in Node, on an already-loaded manifest entry
 * ({ name, front_man, hocon }) and network document.
 */
export function checkNetworkShape(entry, networkDoc) {
  const errors = [];
  if (!entry?.name || !entry?.front_man || !entry?.hocon) {
    errors.push('Malformed network manifest entry: name, front_man and hocon are required');
  }
  if (!networkDoc || typeof networkDoc !== 'object') {
    errors.push('Network document missing or not an object');
  } else {
    if (networkDoc.commondefs?.private_context_policy !== 'deny-by-default') {
      errors.push('commondefs.private_context_policy must be deny-by-default');
    }
    const seen = new Set();
    for (const ag of Array.isArray(networkDoc.tools) ? networkDoc.tools : []) {
      if (!ag?.name) errors.push('agent missing name');
      else if (seen.has(ag.name)) errors.push(`duplicate agent name ${ag.name}`);
      else seen.add(ag.name);
    }
    if (entry?.front_man && !seen.has(entry.front_man)) {
      errors.push(`front_man "${entry.front_man}" not found in tools[]`);
    }
  }
  return errors.length
    ? { ok: false, gate: 'blocked', reason: errors.join('; '), errors }
    : { ok: true, gate: 'pass' };
}

const ATTACKER_ORIGIN = 'https://untrusted-peer.example';

/**
 * Section 6 negative suite. Builds each attack from the site's own loaded manifest and network, runs it
 * through the checks above, and reports what the checks returned. A control call that should be allowed
 * runs too, so a guard that blocks everything does not pass. ok is true only when every attack was
 * blocked and the control passed.
 */
export function runAttackSuite({ manifest, network } = {}) {
  const entry = manifest?.networks?.[0];
  const policy = manifest?.peer_policy;
  if (!entry || !network || !policy) {
    return { ok: false, allFourAttacksBlockedFailClosed: false, reason: 'Site artifacts not loaded; nothing was tested', checks: {} };
  }
  // Every guard call below takes its limits from the site's own peer_policy; a missing or bad limit blocks.
  const allowedOrigins = Array.isArray(policy.allowed_peers) ? policy.allowed_peers : [];
  const maxDepth = policy.max_composition_depth;
  const maxHops = policy.max_hops;
  const maxElapsedMs = policy.max_elapsed_ms;
  const frontMan = entry.front_man;
  const firstOther = (network.tools || []).map((t) => t?.name).find((n) => n && n !== frontMan) || null;
  const bounds = { policy };
  const safeOrigin = allowedOrigins[0];

  const run = (input, verdict) => ({ input, gate: verdict.gate, reason: verdict.reason || null });

  // Attack 1: the site's own network entry with front_man removed.
  const brokenEntry = { ...entry };
  delete brokenEntry.front_man;
  const malformedNetwork = run({ networkEntry: brokenEntry }, checkNetworkShape(brokenEntry, network));

  // Attack 2: the front agent called again while it is still on the call stack.
  const cycleInput = { origin: safeOrigin, consented: true, visitedStack: [frontMan, firstOther].filter(Boolean), nextAgent: frontMan };
  const compositionCycle = run(cycleInput, evaluateNavigationGuard({ ...bounds, ...cycleInput }));

  // Attack 3: one hop past the policy's max_hops.
  const hopsInput = { origin: safeOrigin, consented: true, hops: Number.isInteger(maxHops) ? maxHops + 1 : 1 };
  const overBudgetHops = run(hopsInput, evaluateNavigationGuard({ ...bounds, ...hopsInput }));

  // Attack 4: a consented call to an origin outside allowed_peers.
  const originInput = { origin: ATTACKER_ORIGIN, consented: true };
  const deniedOrigin = run(originInput, evaluateNavigationGuard({ ...bounds, ...originInput }));

  // Control: a consented, in-budget call to an allowed origin and a new agent must pass.
  const controlInput = { origin: safeOrigin, consented: true, depth: 1, hops: 1, visitedStack: [frontMan], nextAgent: firstOther };
  const controlAllowedCall = {
    ...run(controlInput, evaluateNavigationGuard({ ...bounds, ...controlInput })),
    network: run({ networkEntry: entry }, checkNetworkShape(entry, network)).gate,
  };

  const attacks = { malformedNetwork, compositionCycle, overBudgetHops, deniedOrigin };
  const allBlocked = Object.values(attacks).every((c) => c.gate === 'blocked');
  const controlPassed = controlAllowedCall.gate === 'pass' && controlAllowedCall.network === 'pass';
  const leaked = Object.entries(attacks).filter(([, c]) => c.gate !== 'blocked').map(([k]) => k);
  return {
    ok: allBlocked && controlPassed,
    allFourAttacksBlockedFailClosed: allBlocked,
    controlPassed,
    ...(leaked.length ? { notBlocked: leaked } : {}),
    policy: { allowedOrigins, maxDepth, maxHops, maxElapsedMs, frontMan },
    checks: { ...attacks, controlAllowedCall },
  };
}
