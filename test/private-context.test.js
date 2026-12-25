// M2: private context (sly_data) filtering withholds credentials by name at any depth and secrets by value,
// and can't be used to set a prototype. The Node and page copies are the same file.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { filterPrivateContext } from '../src/oaw-core.js';
import { filterPrivateContext as pageFilter } from '../docs/verifier/private-context.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

test('the Node and page copies of the filter are the same file', () => {
  assert.equal(
    fs.readFileSync(path.join(ROOT, 'src/private-context.js'), 'utf8'),
    fs.readFileSync(path.join(ROOT, 'docs/verifier/private-context.js'), 'utf8'),
  );
});

for (const [name, filter] of [['node', filterPrivateContext], ['page', pageFilter]]) {
  test(`${name}: credential-like names are withheld even when allowed`, () => {
    const names = ['authorization', 'credentials', 'pwd', 'passphrase', 'session_cookie', 'bearer_value',
      'api_key', 'access_token', 'client_secret', 'user_password', 'ssn', 'private_note'];
    const data = Object.fromEntries(names.map((n) => [n, 'x']));
    const res = filter(data, names);
    assert.deepEqual({ ...res.forwarded }, {});
    assert.deepEqual(res.withheld.sort(), [...names].sort());
    for (const n of names) assert.match(res.reasons[n], /sensitive name/);
  });

  test(`${name}: a field that isn't named stays home`, () => {
    const res = filter({ correlation_id: 'c1', region: 'us' }, ['correlation_id']);
    assert.deepEqual({ ...res.forwarded }, { correlation_id: 'c1' });
    assert.deepEqual(res.withheld, ['region']);
    assert.equal(res.reasons.region, 'not in allowed_sly_data_fields');
  });

  test(`${name}: an allowed field is withheld when something nested in it is sensitive`, () => {
    const res = filter({ profile: { display: 'Ana', api_key: 'abc' }, tags: ['a', { token: 't' }] }, ['profile', 'tags']);
    assert.deepEqual({ ...res.forwarded }, {});
    assert.match(res.reasons.profile, /profile\.api_key: sensitive name/);
    assert.match(res.reasons.tags, /tags\[1\]\.token: sensitive name/);
  });

  test(`${name}: an allowed field is withheld when a value looks like a secret`, () => {
    const secrets = {
      note: `call me, key is ${['sk-ant-', 'api03-', 'abcdefghij1234567890'].join('')}`,
      gh: ['ghp_', 'A'.repeat(36)].join(''),
      aws: ['AKIA', 'ABCDEFGHIJKLMNOP'].join(''),
      // A fake JWT, built at run time so secret scanners don't flag the test file.
      jwt: [btoa('{"alg":"none"}'), btoa('{"sub":"demo-user"}'), 'not-a-real-signature'].map((p) => p.replace(/=+$/, '')).join('.'),
      header: 'Bearer abcdefghijklmnopqrstuvwx',
      pem: '-----BEGIN PRIVATE KEY-----\nMIIE...\n-----END PRIVATE KEY-----',
      inline: 'password: hunter22',
      nested: { id: 'ok', note: '123-45-6789' },
    };
    const res = filter(secrets, Object.keys(secrets));
    assert.deepEqual({ ...res.forwarded }, {});
    for (const k of Object.keys(secrets)) assert.match(res.reasons[k], /looks like a secret/, k);
  });

  test(`${name}: __proto__, constructor and prototype can't cross or set the prototype`, () => {
    const data = JSON.parse('{"__proto__": {"polluted": true}, "constructor": 1, "prototype": 2, "ok": "yes"}');
    const res = filter(data, ['__proto__', 'constructor', 'prototype', 'ok']);
    assert.equal(Object.getPrototypeOf(res.forwarded), null);
    assert.equal(res.forwarded.polluted, undefined);
    assert.deepEqual(Object.keys(res.forwarded), ['ok']);
    assert.deepEqual(res.withheld.sort(), ['__proto__', 'constructor', 'prototype']);
    const nested = filter(JSON.parse('{"box": {"__proto__": {"polluted": true}}}'), ['box']);
    assert.match(nested.reasons.box, /reserved name/);
    assert.equal({}.polluted, undefined);
  });

  test(`${name}: plain data is copied, other values are withheld`, () => {
    const live = { a: 1 };
    const cyclic = { a: 1 }; cyclic.self = cyclic;
    const deep = {}; let cur = deep; for (let i = 0; i < 20; i++) { cur.n = {}; cur = cur.n; }
    const res = filter(
      { live, list: [1, 'two', null, true], fn: () => 1, date: new Date(0), nan: NaN, cyclic, deep },
      ['live', 'list', 'fn', 'date', 'nan', 'cyclic', 'deep'],
    );
    assert.deepEqual(JSON.parse(JSON.stringify(res.forwarded)), { live: { a: 1 }, list: [1, 'two', null, true] });
    live.a = 2;
    assert.equal(res.forwarded.live.a, 1, 'forwarded values are copies');
    assert.match(res.reasons.fn, /not plain data/);
    assert.match(res.reasons.date, /not plain data/);
    assert.match(res.reasons.nan, /not a finite number/);
    assert.match(res.reasons.cyclic, /refers back to itself/);
    assert.match(res.reasons.deep, /nested too deeply/);
  });

  test(`${name}: bad arguments forward nothing`, () => {
    for (const bad of [null, 'text', ['a'], new Map([['a', 1]])]) {
      const res = filter(bad, ['a']);
      assert.deepEqual({ ...res.forwarded }, {});
    }
    const res = filter({ a: 1 }, 'a');
    assert.deepEqual({ ...res.forwarded }, {});
    assert.deepEqual(res.withheld, ['a']);
  });

  test(`${name}: the page's own sample sends nothing private with the site's empty allow list`, () => {
    const network = JSON.parse(fs.readFileSync(path.join(ROOT, 'docs/sva_verifier_hub.network.json'), 'utf8'));
    const raw = { visitor_byok_key: 'sk-ant-USER-SECRET-NEVER-SHARED', private_ssn: '123-45-6789', public_correlation_tag: 'oaw-demo-01' };
    const res = filter(raw, network.commondefs.allowed_sly_data_fields);
    assert.deepEqual({ ...res.forwarded }, {});
    const opened = filter(raw, Object.keys(raw));
    assert.deepEqual({ ...opened.forwarded }, { public_correlation_tag: 'oaw-demo-01' });
  });
}
