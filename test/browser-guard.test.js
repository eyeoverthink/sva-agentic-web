// The page's guard module (docs/verifier/oaw-guard.js) run in Node against the site's own published files.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { evaluateNavigationGuard as pageGuard, checkNetworkShape, runAttackSuite } from '../docs/verifier/oaw-guard.js';
import { evaluateNavigationGuard as nodeGuard } from '../src/oaw-core.js';

const DOCS = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'docs');
const manifest = JSON.parse(fs.readFileSync(path.join(DOCS, 'agent-manifest.json'), 'utf8'));
const network = JSON.parse(fs.readFileSync(path.join(DOCS, manifest.networks[0].hocon), 'utf8'));

test('attack suite blocks all four attacks against the published config, and lets a normal call through', () => {
  const r = runAttackSuite({ manifest, network });
  assert.equal(r.ok, true);
  assert.equal(r.allFourAttacksBlockedFailClosed, true);
  assert.equal(r.controlPassed, true);
  for (const name of ['malformedNetwork', 'compositionCycle', 'overBudgetHops', 'deniedOrigin']) {
    assert.equal(r.checks[name].gate, 'blocked', name);
    assert.ok(r.checks[name].reason, name);
  }
  assert.match(r.checks.malformedNetwork.reason, /front_man/);
  assert.match(r.checks.compositionCycle.reason, /cycle/);
  assert.match(r.checks.overBudgetHops.reason, new RegExp(`maxHops=${manifest.peer_policy.max_hops}`));
  assert.match(r.checks.deniedOrigin.reason, /Origin denied/);
  assert.equal(r.checks.controlAllowedCall.gate, 'pass');
});

test('the suite reports what the checks return, so a weakened policy shows up as a failure', () => {
  const lax = structuredClone(manifest);
  lax.peer_policy.allowed_peers.push('https://untrusted-peer.example');
  const r = runAttackSuite({ manifest: lax, network });
  assert.equal(r.ok, false);
  assert.equal(r.checks.deniedOrigin.gate, 'pass');
  assert.deepEqual(r.notBlocked, ['deniedOrigin']);

  const tooStrict = structuredClone(manifest);
  tooStrict.peer_policy.max_hops = 0;
  const b = runAttackSuite({ manifest: tooStrict, network });
  assert.equal(b.allFourAttacksBlockedFailClosed, true);
  assert.equal(b.ok, false, 'a policy that also blocks the normal call must not pass');
  assert.equal(b.controlPassed, false);
});

test('the suite refuses to report success when the site files did not load', () => {
  const r = runAttackSuite({});
  assert.equal(r.ok, false);
  assert.deepEqual(r.checks, {});
});

test('checkNetworkShape accepts the published network and rejects broken ones', () => {
  const entry = manifest.networks[0];
  assert.equal(checkNetworkShape(entry, network).gate, 'pass');
  assert.equal(checkNetworkShape({ ...entry, front_man: 'nobody' }, network).gate, 'blocked');
  assert.equal(checkNetworkShape(entry, { ...network, commondefs: {} }).gate, 'blocked');
  assert.equal(checkNetworkShape(entry, { ...network, tools: [...network.tools, network.tools[0]] }).gate, 'blocked');
  assert.equal(checkNetworkShape(entry, null).gate, 'blocked');
});

test('the page guard gives the same verdict as the Node guard', () => {
  const cases = [
    {},
    { origin: 'https://eyeoverthink.github.io', consented: true },
    { origin: 'https://eyeoverthink.github.io', consented: false },
    { origin: 'https://evil.example', consented: true },
    { depth: 4 },
    { hops: 9 },
    { hops: 8, maxHops: 8 },
    { visitedStack: ['a', 'b'], nextAgent: 'a' },
    { visitedStack: ['a', 'b'], nextAgent: 'c' },
    { origin: 'https://x.example', allowedOrigins: ['https://x.example'], consented: true, depth: 2, maxDepth: 1 },
  ];
  for (const c of cases) assert.deepEqual(pageGuard(c), nodeGuard(c), JSON.stringify(c));
});
