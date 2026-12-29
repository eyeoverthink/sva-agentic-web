#!/usr/bin/env node
// Makes a folder that shows this site, and runs the organizers' check on it, on any computer with Node 22 and Chrome.
//   node scripts/make-try-kit.mjs <clone of cognizant-ai-labs/agentic-web> <empty output folder>
import { cpSync, existsSync, mkdirSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const PARTS = ['LICENSE', 'conformance', 'skills/agentify-website/runtime', 'skills/agentify-website/scripts/serve_site.mjs'];

export function makeKit(challenge, out) {
  const root = fileURLToPath(new URL('..', import.meta.url));
  for (const part of PARTS) if (!existsSync(path.join(challenge, part))) throw new Error(`Not a clone of agentic-web: ${part} is missing in ${challenge}`);
  if (existsSync(out) && readdirSync(out).length) throw new Error(`The output folder is not empty: ${out}`);
  mkdirSync(out, { recursive: true });
  for (const part of PARTS) cpSync(path.join(challenge, part), path.join(out, 'agentic-web', part), { recursive: true });
  cpSync(path.join(root, 'docs'), path.join(out, 'site'), { recursive: true });
  for (const f of ['start.mjs', 'check.mjs']) cpSync(path.join(root, 'kit', f), path.join(out, f));
  for (const f of ['LICENSE', 'NOTICE']) cpSync(path.join(root, f), path.join(out, f));
  return out;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  const [challenge, out] = process.argv.slice(2);
  if (!challenge || !out) { console.error('Usage: node scripts/make-try-kit.mjs <agentic-web clone> <empty output folder>'); process.exit(64); }
  console.log(`Made ${makeKit(path.resolve(challenge), path.resolve(out))}`);
}
