#!/usr/bin/env node
// Packs the site into ONE docker-compose.yaml for a Hostinger server made "with Docker and Traefik". Uploads nothing.
//   node scripts/make-server-file.mjs <host name> [output file]
import { createHash } from 'node:crypto';
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';

const root = fileURLToPath(new URL('..', import.meta.url));
const PIECE = 120000;   // Linux refuses one setting of more than 128 KB

export function packSite(dir = path.join(root, 'docs')) {
  const files = {};
  for (const e of readdirSync(dir, { recursive: true, withFileTypes: true })) {
    if (!e.isFile() || e.name === '.nojekyll') continue;
    const full = path.join(e.parentPath, e.name), data = readFileSync(full), text = data.toString('utf8');
    if (!Buffer.from(text).equals(data)) throw new Error(`${full} is not text, and this packs only text`);
    files[path.relative(dir, full).split(path.sep).join('/')] = text;
  }
  const sorted = Object.fromEntries(Object.entries(files).sort(([a], [b]) => (a < b ? -1 : 1)));
  const packed = zlib.brotliCompressSync(Buffer.from(JSON.stringify(sorted)), { params: { [zlib.constants.BROTLI_PARAM_LGWIN]: 24 } });
  const text = packed.toString('base64'), settings = { SITE_SHA256: createHash('sha256').update(packed).digest('hex') };
  for (let i = 0; i * PIECE < text.length; i++) settings[`SITE_${i}`] = text.slice(i * PIECE, (i + 1) * PIECE);
  return { settings, count: Object.keys(sorted).length };
}

export function serverCode() {
  return readFileSync(path.join(root, 'server/serve.js'), 'utf8').split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('//')).join('\n');
}

export function serverFile(host) {
  if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(host || '')) throw new Error('Give only the host name, such as checker.example.com');
  const { settings } = packSite();
  const yaml = (s) => JSON.stringify(s).replaceAll('$', '$$$$');   // compose reads one dollar sign as a setting
  return `services:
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
    healthcheck:
      test: ["CMD", "wget", "-qO-", "http://127.0.0.1:3000/health"]
      interval: 30s
    labels:
      - traefik.enable=true
      - traefik.http.routers.sva-checker.rule=Host(\`${host}\`)
      - traefik.http.routers.sva-checker.entrypoints=websecure
      - traefik.http.routers.sva-checker.tls.certresolver=letsencrypt
      - traefik.http.services.sva-checker.loadbalancer.server.port=3000
`;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  const [host, out = path.join(root, 'dist/docker-compose.yaml')] = process.argv.slice(2), text = serverFile(host);
  mkdirSync(path.dirname(out), { recursive: true });
  writeFileSync(out, text);
  console.log(`${out}: ${text.length} letters, for https://${host}/`);
}
