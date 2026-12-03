#!/usr/bin/env node
// Offline Open Agentic Web MVP Profile 0.3 & NANDA AgentFacts validator.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { validateOpenAgenticSite } from '../src/oaw-core.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DOCS_DIR = path.join(ROOT, 'docs');

const result = validateOpenAgenticSite(DOCS_DIR);
const cardPath = path.join(DOCS_DIR, '.well-known', 'agent-card.json');
if (fs.existsSync(cardPath)) {
  try {
    const card = JSON.parse(fs.readFileSync(cardPath, 'utf8'));
    if (!card?.agentFacts?.identity?.manifestUrl || !Array.isArray(card?.agentFacts?.trustStandards)) {
      result.errors.push('.well-known/agent-card.json missing agentFacts.identity.manifestUrl or trustStandards');
      result.ok = false;
    }
  } catch (e) {
    result.errors.push(`Invalid JSON in .well-known/agent-card.json: ${e.message}`);
    result.ok = false;
  }
}

if (!result.ok) {
  console.error('OAW VALIDATION FAILED:\n' + result.errors.map((e) => '  - ' + e).join('\n'));
  process.exit(1);
}

console.log(JSON.stringify(result, null, 2));
