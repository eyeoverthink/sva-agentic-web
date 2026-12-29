#!/usr/bin/env node
// Packs the site into ONE docker-compose.yaml for a Hostinger server made "with Docker and Traefik". Uploads nothing.
//   node scripts/make-server-file.mjs <host name> <clone of cognizant-ai-labs/agentic-web> [output file]
// Hostinger takes at most 32,768 letters. So what is public already, in the challenge's repository or on this
// repository's main, is fetched by the server from there at a fixed commit, and only the rest is in the file.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';

export const MOST = 32768;
const root = fileURLToPath(new URL('..', import.meta.url));
const LEFT_OUT = new Set(['.nojekyll', 'sva_verifier_hub.hocon', 'runtime/langchain-runner.mjs']);   // sources, which no visitor's browser loads
const git = (dir, ...a) => execFileSync('git', ['-C', dir, ...a], { maxBuffer: 1e8 });

/** The site's files by name, as text, in a fixed order. */
export function siteFiles(dir = path.join(root, 'docs')) {
  const out = [];
  for (const e of readdirSync(dir, { recursive: true, withFileTypes: true })) {
    const full = path.join(e.parentPath, e.name), name = path.relative(dir, full).split(path.sep).join('/');
    if (!e.isFile() || LEFT_OUT.has(name)) continue;
    const data = readFileSync(full), text = data.toString('utf8');
    if (!Buffer.from(text).equals(data)) throw new Error(`${name} is not text, and this packs only text`);
    out.push([name, text]);
  }
  return out.sort(([a], [b]) => (a < b ? -1 : 1));
}

/** The lines of `text` as pieces of `base` ([start, count]) and new lines, or null when that saves nothing. */
export function linesFrom(base, text) {
  const old = base.split('\n'), now = text.split('\n'), where = new Map(), out = [];
  old.forEach((l, i) => where.set(l, [...(where.get(l) || []), i]));
  for (let i = 0; i < now.length;) {
    let best = 0, at = 0;
    for (const s of where.get(now[i]) || []) { let n = 0; while (i + n < now.length && now[i + n] === old[s + n]) n++; if (n > best) [best, at] = [n, s]; }
    if (now.slice(i, i + best).join('').length > 12) { out.push([at, best]); i += best; } else out.push(now[i++]);
  }
  return out;
}

const squeeze = (o) => zlib.brotliCompressSync(Buffer.from(JSON.stringify(o)), { params: { [zlib.constants.BROTLI_PARAM_LGWIN]: 24 } });

/** Public files at fixed commits: [{ letter, url, dir, commit, only }]. */
export function publicPlaces(challenge) {
  return [
    { letter: 'c', url: 'https://raw.githubusercontent.com/cognizant-ai-labs/agentic-web/', dir: challenge, commit: String(git(challenge, 'rev-parse', 'HEAD')).trim(), only: 'skills/agentify-website/' },
    { letter: 's', url: 'https://raw.githubusercontent.com/eyeoverthink/sva-agentic-web/', dir: root, commit: String(git(root, 'rev-parse', 'origin/main')).trim(), only: 'docs/' },
  ];
}

export function packSite(places) {
  const files = siteFiles(), known = new Map(), from = {};
  for (const p of places) {
    from[p.letter] = `${p.url}${p.commit}/${p.only}`;
    for (const name of String(git(p.dir, 'ls-tree', '-r', '--name-only', p.commit, p.only)).split('\n').filter((n) => /\.(js|mjs|json|css|html|svg|md|txt)$/.test(n))) {
      known.set(p.letter + name.slice(p.only.length), git(p.dir, 'show', `${p.commit}:${name}`).toString('utf8'));
    }
  }
  const same = new Map([...known].map(([at, text]) => [text, at])), plan = {};
  for (const [name, text] of files) {
    if (same.has(text)) { plan[name] = same.get(text); continue; }
    let best = ['', ...text.split('\n')], size = squeeze(best).length;
    for (const [at, base] of known) {
      if (at.split('.').pop() !== name.split('.').pop() || base.length > 60000) continue;
      const pieces = linesFrom(base, text);
      if (!pieces.some(Array.isArray)) continue;
      const n = squeeze([at, ...pieces]).length;
      if (n < size) { best = [at, ...pieces]; size = n; }
    }
    plan[name] = best;
  }
  return { SITE: squeeze({ from, files: plan }).toString('base64'), SITE_SHA256: createHash('sha256').update(JSON.stringify(files)).digest('hex') };
}

export function serverCode() {
  return readFileSync(path.join(root, 'server/serve.js'), 'utf8').split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('//')).join('\n');
}

export function serverFile(host, settings) {
  if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(host || '')) throw new Error('Give only the host name, such as checker.example.com');
  const yaml = (s) => JSON.stringify(s).replaceAll('$', '$$$$');   // compose reads one dollar sign as a setting
  const file = `services:
  site:
    image: node:22-alpine
    restart: unless-stopped
    user: node
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    command: ["node", "-e", ${yaml(serverCode())}]
    environment:
${Object.entries(settings).map(([k, v]) => `      ${k}: "${v}"`).join('\n')}
    volumes: ["kept:/home/node"]
    healthcheck:
      test: ["CMD", "wget", "-qO-", "http://127.0.0.1:3000/health"]
      interval: 30s
    labels:
      - traefik.enable=true
      - traefik.http.routers.sva-checker.rule=Host(\`${host}\`)
      - traefik.http.routers.sva-checker.entrypoints=websecure
      - traefik.http.routers.sva-checker.tls.certresolver=letsencrypt
      - traefik.http.services.sva-checker.loadbalancer.server.port=3000
volumes:
  kept:
`;
  if (file.length > MOST) throw new Error(`The file has ${file.length} letters, and Hostinger takes ${MOST}`);
  return file;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  const [host, challenge, out = path.join(root, 'dist/docker-compose.yaml')] = process.argv.slice(2);
  if (!challenge) { console.error('Usage: node scripts/make-server-file.mjs <host name> <agentic-web clone> [output file]'); process.exit(64); }
  const text = serverFile(host, packSite(publicPlaces(path.resolve(challenge))));
  mkdirSync(path.dirname(out), { recursive: true });
  writeFileSync(out, text);
  console.log(`${out}: ${text.length} letters, for https://${host}/`);
}
