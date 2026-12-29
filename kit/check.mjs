// Runs the organizers' own Stage 1 check on the copy of the site in this folder. It opens Chrome's window by itself and
// uses the page like a visitor, with a made-up key and scripted answers, so it costs nothing.
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const at = (p) => fileURLToPath(new URL(p, import.meta.url));
const port = process.env.PORT || '8091';
const site = `http://127.0.0.1:${port}/`;
const server = spawn(process.execPath, [at('./agentic-web/skills/agentify-website/scripts/serve_site.mjs'), at('./site'), '--port', port], { stdio: 'ignore' });
for (const sig of ['SIGINT', 'SIGTERM', 'exit']) process.on(sig, () => { server.kill(); if (sig !== 'exit') process.exit(130); });
const up = async () => { for (let i = 0; i < 50; i++) { try { if ((await fetch(site)).ok) return true; } catch { /* not up yet */ } await new Promise((r) => setTimeout(r, 200)); } return false; };
if (!(await up())) { server.kill(); console.log(`The site did not start at ${site}. Is something else using port ${port}?`); process.exit(2); }
const check = spawn(process.execPath, [at('./agentic-web/conformance/check_site.mjs'), site, '--local-site', ...process.argv.slice(2)], { stdio: 'inherit' });
check.on('exit', (code) => { server.kill(); console.log('\nThe line that starts with "Result:" is the answer. It has to say PASS.'); process.exit(code ?? 2); });
