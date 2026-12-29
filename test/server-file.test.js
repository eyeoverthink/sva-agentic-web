import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { packSite, serverCode, serverFile } from '../scripts/make-server-file.mjs';
import { addressParts } from '../scripts/set-address.mjs';

const doc = (p) => readFileSync(new URL(`../docs/${p}`, import.meta.url), 'utf8');

test('the packed server program serves the site unchanged, with the headers other sites need', async () => {
  const { settings } = packSite();
  for (const v of Object.values(settings)) assert.ok(v.length < 128000);
  const child = spawn(process.execPath, ['-e', serverCode()], { env: { PATH: process.env.PATH, PORT: '18921', ...settings } });
  const at = 'http://127.0.0.1:18921';
  try {
    for (let i = 0; i < 60; i++) { try { if ((await fetch(`${at}/health`)).ok) break; } catch { /* not up yet */ } await new Promise((r) => setTimeout(r, 100)); }
    for (const p of ['agent-manifest.json', 'sva_verifier_hub.network.json', '.well-known/agent-card.json', 'site.js', 'runtime/generated/agent-runner.bundle.js']) {
      const r = await fetch(`${at}/${p}`);
      assert.equal(r.status, 200, p);
      assert.equal(await r.text(), doc(p), p);
      assert.equal(r.headers.get('access-control-allow-origin'), '*', p);
    }
    assert.match((await fetch(`${at}/site.js`)).headers.get('content-type'), /^text\/javascript/);
    assert.match((await fetch(`${at}/runtime/sandbox-worker.js`)).headers.get('content-security-policy'), /connect-src 'none'/);
    const home = await fetch(`${at}/`);
    assert.equal(await home.text(), doc('index.html'));
    assert.equal(home.headers.get('x-frame-options'), null);
    assert.equal((await fetch(`${at}/../package.json`)).status, 404);
    assert.equal((await fetch(`${at}/nothing-here`)).status, 404);
    assert.equal((await fetch(`${at}/%zz`)).status, 404);
    assert.equal((await fetch(`${at}/`, { method: 'POST' })).status, 405);
  } finally { child.kill(); }
});

test('the compose file has one site, no open ports, and refuses a bad name', () => {
  const file = serverFile('checker.example.com');
  assert.match(file, /Host\(`checker\.example\.com`\)/);
  assert.doesNotMatch(file, /ports:|volumes:|docker\.sock/);
  assert.doesNotMatch(file.replaceAll('$$', ''), /\$/);
  for (const bad of ['', 'localhost', 'a.b`)', 'https://a.b']) assert.throws(() => serverFile(bad));
  assert.deepEqual(addressParts('https://a.b/c/'), { url: 'https://a.b/c/', did: 'did:web:a.b:c' });
  assert.throws(() => addressParts('http://a.b/'));
});
