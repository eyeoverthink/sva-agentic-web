// Pure ES module (no DOM, no network): the MVP Profile 0.3 Section 3 navigation guard, the network-shape
// check, and the Section 6 negative interop suite that runs real attacks through them. Used by the page's
// button 5 and importable from Node for tests. evaluateNavigationGuard matches src/oaw-core.js; a parity
// test (test/browser-guard.test.js) keeps the two in step.

const DEFAULT_ALLOWED_ORIGINS = ['https://eyeoverthink.github.io'];

/**
 * MVP Profile 0.3 Section 3.1 / 3.2: bounded depth, bounded hops, origin policy, and cycle detection.
 */
export function evaluateNavigationGuard({
  origin,
  allowedOrigins = DEFAULT_ALLOWED_ORIGINS,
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
  const allowedOrigins = Array.isArray(policy.allowed_peers) ? policy.allowed_peers : DEFAULT_ALLOWED_ORIGINS;
  const maxDepth = Number.isInteger(policy.max_composition_depth) ? policy.max_composition_depth : 3;
  const maxHops = Number.isInteger(policy.max_hops) ? policy.max_hops : 8;
  const frontMan = entry.front_man;
  const firstOther = (network.tools || []).map((t) => t?.name).find((n) => n && n !== frontMan) || null;
  const bounds = { allowedOrigins, maxDepth, maxHops };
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
  const hopsInput = { origin: safeOrigin, consented: true, hops: maxHops + 1 };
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
    policy: { allowedOrigins, maxDepth, maxHops, frontMan },
    checks: { ...attacks, controlAllowedCall },
  };
}
