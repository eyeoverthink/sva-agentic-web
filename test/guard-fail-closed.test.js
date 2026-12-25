// M1: the navigation guard fails closed on missing or bad input, enforces max_elapsed_ms, catches cycles
// already in the stack, and reads its limits from peer_policy. Node and page guards must agree on every case.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { evaluateNavigationGuard as nodeGuard } from '../src/oaw-core.js';
import { evaluateNavigationGuard as pageGuard } from '../docs/verifier/oaw-guard.js';

const DOCS = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'docs');
const policy = JSON.parse(fs.readFileSync(path.join(DOCS, 'agent-manifest.json'), 'utf8')).peer_policy;
const ok = { origin: 'https://eyeoverthink.github.io', consented: true };

for (const [name, guard] of [['node', nodeGuard], ['page', pageGuard]]) {
  const blocked = (input, re) => {
    const v = guard(input);
    assert.equal(v.gate, 'blocked', `${name} ${JSON.stringify(input)}`);
    assert.equal(v.ok, false);
    if (re) assert.match(v.reason, re);
  };

  test(`${name}: a normal call passes, with explicit limits and with the site's peer_policy`, () => {
    assert.equal(guard(ok).gate, 'pass');
    assert.equal(guard({ ...ok, depth: 3, hops: 8, visitedStack: ['a', 'b'], nextAgent: 'c' }).gate, 'pass');
    assert.equal(guard({ ...ok, policy, depth: 1, hops: 2, elapsedMs: 900, visitedStack: ['trust_coordinator'], nextAgent: 'privacy_sentinel' }).gate, 'pass');
    assert.equal(guard({ ...ok, origin: 'https://eyeoverthink.github.io/sva-agentic-web/' }).gate, 'pass', 'a page URL on an allowed origin passes');
  });

  test(`${name}: no origin, or a bad one, is blocked instead of skipping the origin and consent checks`, () => {
    blocked({ consented: false }, /Origin is required/);
    blocked({}, /Origin is required/);
    blocked({ origin: '', consented: true }, /Origin is required/);
    blocked({ origin: 42, consented: true }, /Origin is required/);
    blocked({ origin: 'not a url', consented: true }, /not a valid URL/);
    blocked({ origin: 'https://eyeoverthink.github.io.evil.example', consented: true }, /Origin denied/);
    blocked({ origin: 'http://eyeoverthink.github.io', consented: true }, /Origin denied/);
  });

  test(`${name}: consent must be exactly true`, () => {
    blocked({ ...ok, consented: 'yes' }, /consent/);
    blocked({ ...ok, consented: 1 }, /consent/);
    blocked({ origin: ok.origin }, /consent/);
  });

  test(`${name}: non-integer or negative depth and hops are blocked`, () => {
    for (const depth of ['abc', NaN, -1, 1.5, null, '2']) blocked({ ...ok, depth }, /depth must be a non-negative integer/);
    for (const hops of ['abc', NaN, -1, 2.5, null, Infinity]) blocked({ ...ok, hops }, /hop count must be a non-negative integer/);
    blocked({ ...ok, depth: 4 }, /exceeds maxDepth=3/);
    blocked({ ...ok, hops: 9 }, /exceeds maxHops=8/);
  });

  test(`${name}: a cycle already in the stack is blocked, not only one formed by nextAgent`, () => {
    blocked({ ...ok, visitedStack: ['a', 'b', 'a'] }, /cycle detected involving agent "a"/);
    blocked({ ...ok, visitedStack: ['a', 'b'], nextAgent: 'a' }, /cycle/);
    blocked({ ...ok, visitedStack: 'a,b' }, /visitedStack must be a list/);
    blocked({ ...ok, visitedStack: ['a', 7] }, /visitedStack must be a list/);
    blocked({ ...ok, nextAgent: 5 }, /nextAgent must be an agent name/);
  });

  test(`${name}: limits come from peer_policy, max_elapsed_ms is enforced, and a bad policy blocks`, () => {
    blocked({ ...ok, policy, elapsedMs: policy.max_elapsed_ms + 1 }, new RegExp(`maxElapsedMs=${policy.max_elapsed_ms}`));
    assert.equal(guard({ ...ok, policy, elapsedMs: policy.max_elapsed_ms }).gate, 'pass');
    blocked({ ...ok, policy, elapsedMs: NaN }, /Elapsed time must be/);
    blocked({ ...ok, policy, elapsedMs: -5 }, /Elapsed time must be/);
    blocked({ ...ok, policy, hops: policy.max_hops + 1 }, new RegExp(`maxHops=${policy.max_hops}`));
    blocked({ ...ok, policy: { ...policy, max_hops: 2 }, hops: 3 }, /maxHops=2/);
    blocked({ ...ok, policy: { ...policy, allowed_peers: [] } }, /Origin denied/);
    blocked({ ...ok, policy: { ...policy, allowed_peers: undefined } }, /must be a list/);
    blocked({ ...ok, policy: { ...policy, max_hops: '8' } }, /maxHops must be/);
    blocked({ ...ok, policy: { ...policy, max_composition_depth: undefined } }, /maxDepth must be/);
    blocked({ ...ok, policy: { ...policy, max_elapsed_ms: undefined } }, /max_elapsed_ms/);
    blocked({ ...ok, policy: 'strict' }, /peer_policy must be an object/);
    // The policy wins over explicit limits passed alongside it.
    blocked({ ...ok, policy, maxHops: 100, hops: policy.max_hops + 1 }, /exceeds maxHops/);
  });

  test(`${name}: bad explicit limits block`, () => {
    blocked({ ...ok, maxHops: NaN }, /maxHops must be/);
    blocked({ ...ok, maxDepth: -1 }, /maxDepth must be/);
    blocked({ ...ok, allowedOrigins: 'https://eyeoverthink.github.io' }, /must be a list/);
    blocked({ ...ok, maxElapsedMs: 1000, elapsedMs: 1001 }, /maxElapsedMs=1000/);
  });
}

test('the Node and page guards agree on every fail-closed case', () => {
  const cases = [
    {}, { consented: false }, { origin: 'not a url', consented: true }, { ...ok, depth: 'abc' }, { ...ok, hops: NaN },
    { ...ok, visitedStack: ['a', 'b', 'a'] }, { ...ok, policy, elapsedMs: 15001 }, { ...ok, policy, elapsedMs: 10 },
    { ...ok, policy: { ...policy, allowed_peers: [] } }, { ...ok, origin: 'https://eyeoverthink.github.io/x' },
    { ...ok, consented: 'yes' }, { ...ok, nextAgent: 5 }, { ...ok, maxElapsedMs: 5, elapsedMs: 6 },
  ];
  for (const c of cases) assert.deepEqual(pageGuard(c), nodeGuard(c), JSON.stringify(c));
});
