// Runs the organizers' own Stage 1 check. It opens Chrome's window by itself and uses the page like a visitor, with a
// made-up key and scripted answers, so it costs nothing.
//   node check.mjs            checks the live site, at the address in site/agent-manifest.json
//   node check.mjs --here     checks the copy in this folder instead, with nothing online
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const at = (p) => fileURLToPath(new URL(p, import.meta.url));
const args = process.argv.slice(2), here = args.includes('--here'), port = process.env.PORT || '8091';
let site = JSON.parse(readFileSync(at('./site/agent-manifest.json'), 'utf8')).site.url, server = null;
if (here) {
  site = `http://127.0.0.1:${port}/`;
  server = spawn(process.execPath, [at('./agentic-web/skills/agentify-website/scripts/serve_site.mjs'), at('./site'), '--port', port], { stdio: 'ignore' });
  for (const sig of ['SIGINT', 'SIGTERM', 'exit']) process.on(sig, () => { server.kill(); if (sig !== 'exit') process.exit(130); });
  const up = async () => { for (let i = 0; i < 50; i++) { try { if ((await fetch(site)).ok) return true; } catch { /* not up yet */ } await new Promise((r) => setTimeout(r, 200)); } return false; };
  if (!(await up())) { console.log(`The site did not start at ${site}. Is something else using port ${port}?`); process.exit(2); }
}
console.log(`Checking ${site}`);
const check = spawn(process.execPath, [at('./agentic-web/conformance/check_site.mjs'), site, ...(here ? ['--local-site'] : []), ...args.filter((a) => a !== '--here')], { stdio: 'inherit' });
check.on('exit', (code) => { console.log('\nThe line that starts with "Result:" is the answer. It has to say PASS.'); process.exit(code ?? 2); });
