import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import http from 'node:http';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { linesFrom, packSite, serverCode, serverFile, siteFiles } from '../scripts/make-server-file.mjs';
import { addressParts } from '../scripts/set-address.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const commit = String(execFileSync('git', ['-C', root, 'rev-parse', 'HEAD~1'])).trim();
let harm = false;
// Stands in for GitHub: gives this repository's files at any commit.
const github = http.createServer((q, r) => {
  const [, c, ...p] = q.url.split('/');
  try { r.end(execFileSync('git', ['-C', root, 'show', `${c}:${p.join('/')}`], { maxBuffer: 1e8, stdio: ['ignore', 'pipe', 'ignore'] }) + (harm ? ' ' : '')); } catch { r.writeHead(404); r.end(); }
});
await new Promise((r) => github.listen(18920, '127.0.0.1', r));
const settings = packSite([{ letter: 's', url: 'http://127.0.0.1:18920/', dir: root, commit, only: 'docs/' }]);
const keep = mkdtempSync(path.join(os.tmpdir(), 'kept site '));
test.after(() => { github.close(); github.closeAllConnections(); rmSync(keep, { recursive: true, force: true }); });

function start(port) {
  const child = spawn(process.execPath, ['-e', serverCode()], { env: { PATH: process.env.PATH, PORT: String(port), KEEP: keep, ...settings } });
  child.said = ''; for (const s of [child.stdout, child.stderr]) s.on('data', (d) => { child.said += d; });
  return child;
}
const until = async (yes) => { for (let i = 0; i < 80; i++) { if (await yes()) return true; await new Promise((r) => setTimeout(r, 100)); } return false; };
const up = (at) => until(() => fetch(`${at}/health`).then((r) => r.ok, () => false));

test('a changed download is refused and nothing is served', async () => {
  harm = true;
  const child = start(18922);
  try {
    assert.ok(await until(() => child.said.includes('not the ones that were packed')));
    await assert.rejects(fetch('http://127.0.0.1:18922/health'));
  } finally { harm = false; child.kill(); }
});

test('the server serves the site unchanged, with the headers other sites need, and starts again without GitHub', async () => {
  const at = 'http://127.0.0.1:18921';
  let child = start(18921);
  try {
    assert.ok(await up(at), child.said);
    for (const [name, text] of siteFiles()) {
      const r = await fetch(`${at}/${name}`);
      assert.equal(r.status, 200, name);
      assert.equal(await r.text(), text, name);
      assert.equal(r.headers.get('access-control-allow-origin'), '*', name);
      if (/\.m?js$/.test(name)) assert.match(r.headers.get('content-type'), /^text\/javascript/);
    }
    assert.match((await fetch(`${at}/runtime/sandbox-worker.js`)).headers.get('content-security-policy'), /connect-src 'none'/);
    const home = await fetch(`${at}/`);
    assert.equal(await home.text(), readFileSync(path.join(root, 'docs/index.html'), 'utf8'));
    assert.equal(home.headers.get('x-frame-options'), null);
    for (const bad of ['../package.json', 'nothing-here', '%zz']) assert.equal((await fetch(`${at}/${bad}`)).status, 404);
    assert.equal((await fetch(`${at}/`, { method: 'POST' })).status, 405);
    await new Promise((r) => { child.on('exit', r); child.kill(); });
    harm = true;   // GitHub gives wrong files now, and the kept copy has to do
    child = start(18921);
    assert.ok(await up(at), child.said);
  } finally { harm = false; child.kill(); }
});

test('the compose file has one site, no open ports, and refuses a bad name or too much', () => {
  const file = serverFile('checker.example.com', settings);
  assert.match(file, /Host\(`checker\.example\.com`\)/);
  assert.doesNotMatch(file, /ports:|docker\.sock/);
  assert.doesNotMatch(file.replaceAll('$$', ''), /\$/);
  assert.throws(() => serverFile('a.example.com', { SITE: 'x'.repeat(33000) }), /Hostinger takes/);
  for (const bad of ['', 'localhost', 'a.b`)', 'https://a.b']) assert.throws(() => serverFile(bad, settings));
  assert.deepEqual(linesFrom('a long line here\nanother long line', 'new\na long line here\nanother long line\nend'), ['new', [0, 2], 'end']);
  assert.deepEqual(addressParts('https://a.b/c/'), { url: 'https://a.b/c/', did: 'did:web:a.b:c' });
  assert.throws(() => addressParts('http://a.b/'));
});
