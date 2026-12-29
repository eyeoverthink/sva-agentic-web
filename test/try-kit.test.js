import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { makeKit, PARTS } from '../scripts/make-try-kit.mjs';

// A stand-in for the organizers' repository, so this test needs no second clone and no Chrome.
function standIn(dir) {
  for (const part of PARTS) {
    const p = path.join(dir, part);
    if (path.extname(p) || part === 'LICENSE') { mkdirSync(path.dirname(p), { recursive: true }); writeFileSync(p, ''); } else mkdirSync(p, { recursive: true });
  }
  writeFileSync(path.join(dir, 'skills/agentify-website/scripts/serve_site.mjs'), "import http from 'node:http'; http.createServer((q, r) => r.end('ok')).listen(Number(process.argv[4]), '127.0.0.1');");
  writeFileSync(path.join(dir, 'conformance/check_site.mjs'), "console.log('ARGS ' + process.argv.slice(2).join(' ')); process.exit(process.argv.includes('--bad') ? 1 : 0);");
}

const run = (file, args, port) => new Promise((done) => {
  const child = spawn(process.execPath, [file, ...args], { env: { ...process.env, PORT: String(port) } });
  let out = ''; child.stdout.on('data', (d) => { out += d; });
  child.on('exit', (code) => done({ code, out }));
});

test('the try-it folder holds this site unchanged, and passes the check\'s answer on', async () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), 'try kit '));
  try {
    const challenge = path.join(tmp, 'challenge'); standIn(challenge);
    const kit = makeKit(challenge, path.join(tmp, 'kit'));
    assert.equal(readFileSync(path.join(kit, 'site/index.html'), 'utf8'), readFileSync(new URL('../docs/index.html', import.meta.url), 'utf8'));
    const good = await run(path.join(kit, 'check.mjs'), ['--here'], 18911);
    assert.equal(good.code, 0);
    assert.match(good.out, /ARGS http:\/\/127\.0\.0\.1:18911\/ --local-site/);
    assert.equal((await run(path.join(kit, 'check.mjs'), ['--here', '--bad'], 18912)).code, 1);
    const live = JSON.parse(readFileSync(path.join(kit, 'site/agent-manifest.json'), 'utf8')).site.url;
    assert.ok((await run(path.join(kit, 'check.mjs'), [], 18914)).out.includes(`ARGS ${live}\n`));
    // Closing the starter must close the site: the server may not live on in a second program.
    const started = spawn(process.execPath, [path.join(kit, 'start.mjs')], { env: { ...process.env, PORT: '18913' } });
    const answers = () => fetch('http://127.0.0.1:18913/').then((r) => r.ok, () => false);
    for (let i = 0; i < 50 && !(await answers()); i++) await new Promise((r) => setTimeout(r, 100));
    assert.equal(await answers(), true);
    await new Promise((r) => { started.on('exit', r); started.kill('SIGKILL'); });
    assert.equal(await answers(), false);
    assert.throws(() => makeKit(challenge, kit), /not empty/);
    assert.throws(() => makeKit(tmp, path.join(tmp, 'other')), /Not a clone/);
  } finally { rmSync(tmp, { recursive: true, force: true }); }
});
