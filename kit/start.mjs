// Shows the site on this computer only. Nothing goes online except what you send to the AI provider you pick on the page.
// Stop it with Ctrl+C, or close the window. The server runs in this same program, so closing the window ends it too.
import { fileURLToPath } from 'node:url';

const at = (p) => fileURLToPath(new URL(p, import.meta.url));
const port = process.env.PORT || '8080';
console.log(`Open this address in Chrome: http://127.0.0.1:${port}/`);
process.argv = [process.argv[0], at('./agentic-web/skills/agentify-website/scripts/serve_site.mjs'), at('./site'), '--port', port];
await import('./agentic-web/skills/agentify-website/scripts/serve_site.mjs');
