#!/usr/bin/env node
// Writes the site's public address into the files that name it. Afterwards run the challenge's build_network.mjs once (README).
//   node scripts/set-address.mjs https://example.com/
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

export function addressParts(address) {
  const url = new URL(address);
  if (url.protocol !== 'https:' || !url.pathname.endsWith('/') || url.search || url.hash) throw new Error('Give the https address of the site folder, with a / at the end');
  return { url: url.href, did: `did:web:${[url.host.replace(':', '%3A'), ...url.pathname.split('/').filter(Boolean)].join(':')}` };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const { url, did } = addressParts(process.argv[2]);
  const at = (p) => fileURLToPath(new URL(`../${p}`, import.meta.url));
  const old = JSON.parse(readFileSync(at('docs/agent-manifest.json'), 'utf8')).site.url;
  const oldDid = addressParts(old).did;
  for (const p of ['docs/agent-manifest.json', 'docs/.well-known/agent-card.json', 'README.md', 'package.json']) {
    writeFileSync(at(p), readFileSync(at(p), 'utf8').replaceAll(old, url).replaceAll(oldDid, did));
  }
  console.log(`${old} -> ${url}`);
}
