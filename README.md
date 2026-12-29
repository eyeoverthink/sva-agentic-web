# SVA Open Agentic Web Node

**Check what an AI agent tells you before you act on it.** AI agents hand each other text, claims and receipts. This site
checks all three in your browser: what is hidden in the text, which numbers and identifiers the source does not back up,
and who signed the receipt. Built for the [Open Agentic Web Challenge](https://github.com/cognizant-ai-labs/agentic-web)
on its Minimum Viable Specification (Profile 0.3).

- **Live site:** https://sva-checker.srv2067485.hstgr.cloud/
- **Network URL for other agent sites:** `https://sva-checker.srv2067485.hstgr.cloud/sva_verifier_hub`
- **Dependencies:** [`@eyeoverthink/sva-gate`](https://www.npmjs.com/package/@eyeoverthink/sva-gate) 2.x (Apache-2.0)
  for the Node checks and MCP server; the [nsdeploy](https://github.com/cognizant-ai-lab/nsdeploy) browser runtime
  (Apache-2.0) as shipped in the challenge repository's agentify-website skill, for the assistant.

## What the agents do

Four agents run in the visitor's browser on the visitor's own AI key:

| Agent | Job | Tools |
| --- | --- | --- |
| `trust_coordinator` | Talks to the visitor, asks the other three, gives one plain answer | `fill_check_inputs`, `publish_signed_attestation` |
| `privacy_sentinel` | Hidden characters, secrets, email addresses, instruction-like text | `seal_untrusted_text` |
| `epistemic_judge` | Numbers and identifiers in the claim that the source lacks | `audit_epistemic_claims` |
| `receipt_arbiter` | SVA-ER/1 and AER-1 v0.4 receipts | `verify_execution_receipt` |

The checks are ordinary code in [`docs/verifier/checks.js`](./docs/verifier/checks.js). The model decides which to run and
explains the result; it can't change one. What keeps it honest:

- **Text left in the page's boxes is sealed before any model sees it.** Secrets and email addresses become labels.
  Text typed in the chat goes to the AI provider as typed.
- **No agent can choose which key to trust.** Trusted keys come only from the visitor's own box.
- **No agent can approve a signature.** The page runs its checks again, then asks the visitor. If a box changes while
  the question is open, nothing is signed.
- **Other sites' agents can call the three read-only checks** through [`docs/bridge/`](./docs/bridge/bridge-actions.js).
  They can't fill in the page or sign.

What it can't do: say whether a claim is true, judge wording, look anything up, or say who owns a key. The page's buttons
run the same checks with no AI model and no key.

## Public Open Agentic Web Endpoints (HTTPS + CORS)

| Artifact | Purpose (MVP Profile 0.3 / NANDA) |
| --- | --- |
| [`agent-manifest.json`](./docs/agent-manifest.json) | Declares `sva_verifier_hub`, BYOK isolation policy (`key_disclosed_to_peers: false`), `peer_policy`, `actions.agentTools` (`read` / `irreversible`), and MCP config |
| [`sva_verifier_hub.network.json`](./docs/sva_verifier_hub.network.json) | The resolved network, built from [`sva_verifier_hub.hocon`](./docs/sva_verifier_hub.hocon) (`trust_coordinator` -> `privacy_sentinel`, `receipt_arbiter`, `epistemic_judge`) with `private_context_policy: "deny-by-default"` |
| [`links.json`](./docs/links.json) | Peer-network link map (empty: this site calls no partner sites) |
| [`.well-known/agent-card.json`](./docs/.well-known/agent-card.json) | A2A Agent Card + MIT NANDA `AgentFacts` passport (`SVA-ER/1`, `OPEG/1`, `SVA-JEV/1`, `AER-1-v0.4`) |

## MVP Profile 0.3 Section 6 Interoperability Checklist

| Spec Requirement | Implementation in `sva-agentic-web` |
| --- | --- |
| **Static JSON network + manifest over HTTPS/CORS** | Served from `docs/` by [`server/serve.js`](./server/serve.js), which lets every site read the files |
| **In-browser JS execution + Pluggable Inference / BYOK** | [`docs/runtime/`](./docs/runtime/README.md) runs the published network in the page on the visitor's own key: Otari by default, or any OpenAI-compatible provider that allows browser calls. The key stays in this site's browser storage and goes only to the provider the visitor picks |
| **Cross-site consent & `sly_data` private context isolation** | `filterPrivateContext()` enforces deny-by-default scrubbing: only fields named in `allowed_sly_data_fields` can cross, and never one whose name (at any depth) looks like a credential or whose value looks like a secret or SSN. `#btn-peer-consent` then names the peer origin and each field that would cross, and shares nothing until you press Share (`docs/verifier/peer-consent.js`) |
| **Human-owned irreversible writes** | `publish_signed_attestation` (`effect: "irreversible"`) is offered only after button 1 passed every check on the same inputs; the attestation carries that evidence (input digest, receipt check, claim audit), and `operatorApproved` is set only when a person presses Approve. It opens an explicit confirmation UI card before minting a complete `SVA-ER/1` receipt with the page's WebCrypto Ed25519 key. The receipt stays on the page (nothing is published); Copy or Download it and check it in **2c** or with sva-gate, pinned to the signer key shown with it |
| **Negative safety & budget gates** | `evaluateNavigationGuard()` & `#btn-safety-checks` test malformed networks, cycles (`A->B->A`), over-budget hops, and unapproved origins against this site's own policy; the runtime enforces its own limits when the agents run |
| **Cross-format cryptographic receipts & MCP** | Verifies both `SVA-ER/1` and IETF `AER-1` v0.4 receipts and exposes 5 tools via [oaw-sva-mcp.mjs](./mcp/oaw-sva-mcp.mjs) |

## What "verified" means here

A receipt is **verified** only when it is intact **and** signed by an Ed25519 key you name (`expectedPublicKeys` in
`verifyAgentReceipt`; `SVA_OAW_TRUSTED_KEYS` for the MCP server; the "Trusted public key" box on the page). An intact receipt
without a trusted key is **integrity only** — anyone can mint an intact receipt with their own key, so it says nothing about
who produced it. Small-order Ed25519 keys, which verify any message without a private key, are refused. IETF AER-1 v0.4
receipts carry no issuer signature, so they are never more than integrity only; their deliverable is checked against
their outputs. The page's buttons 2a/2b are self-tests on receipts the page makes itself; 2c verifies one you were given.

## Quick Start & Conformance Validation

```bash
npm install
npm run validate-oaw
npm test
```

After a change to `docs/sva_verifier_hub.hocon` or `docs/agent-manifest.json`, rebuild the published files, and run the
challenge's own check on the live site. Both need [cognizant-ai-labs/agentic-web](https://github.com/cognizant-ai-labs/agentic-web)
cloned next to this repository, and the check needs Chrome:

```bash
node ../agentic-web/skills/agentify-website/scripts/build_network.mjs docs/sva_verifier_hub.hocon --manifest docs/agent-manifest.json
node ../agentic-web/conformance/check_site.mjs https://sva-checker.srv2067485.hstgr.cloud/
```

### Try it on your own computer first

Nothing goes online. With Node 22 and Chrome, and [cognizant-ai-labs/agentic-web](https://github.com/cognizant-ai-labs/agentic-web)
cloned next to this repository:

```bash
node scripts/make-try-kit.mjs ../agentic-web ../sva-checker-try-it   # makes the folder
node ../sva-checker-try-it/start.mjs                                 # shows the site at http://127.0.0.1:8080/
node ../sva-checker-try-it/check.mjs --here                          # runs the challenge's own check on it in Chrome
node ../sva-checker-try-it/check.mjs                                 # the same on the live site
```

### Put it on a server

For a Hostinger server made "with Docker and Traefik". One small file starts the site; nothing else on the server is
changed, no port is opened, and Traefik gets the certificate by itself:

```bash
node scripts/set-address.mjs https://<name>/       # writes the address into the public files
node ../agentic-web/skills/agentify-website/scripts/build_network.mjs docs/sva_verifier_hub.hocon --manifest docs/agent-manifest.json
node scripts/make-server-file.mjs <name> ../agentic-web   # makes dist/docker-compose.yaml
```

Hostinger takes at most 32,768 letters. So the server fetches what is public already from GitHub, at fixed commits, and
the file holds only the rest. All files together have to match one fingerprint, or nothing is served. The server keeps a
copy, so later starts don't need GitHub.

Look first at what already runs there. Then make a new Docker Manager project called `sva-checker` with that file. To
change the site, make the file again and replace the one in that project. To take it off, delete that project only.

`docs/runtime/` is copied unchanged from that repository's skill; don't edit it here. This site's own code is in
`docs/verifier/`, `docs/site.js`, `docs/site-actions.js` and `docs/bridge/bridge-actions.js`.

## Built-in limits

- Numbers of one digit in a claim are not checked, so "9 checks" passes where the source says 12.
- Agents take at most 20,000 characters of text at a time and 60,000 of a receipt. The page's own buttons have no such limit.
- An agent may take at most 12 steps for one question.
- The assistant calls no partner sites. Any other site may call the three read-only checks.
- The model used when a visitor picks none is `alibaba/qwen3.8-flash` on Mozilla Otari.

## MCP server

`npm run mcp` (or the `sva-oaw-mcp` bin) starts a stdio MCP server with 5 tools. Trust decisions come from the
person running the server and the human using the client, never from the model calling a tool:

| Setting (environment) | Effect |
| --- | --- |
| `SVA_OAW_TRUSTED_KEYS` | Hex Ed25519 keys, comma or space separated. `oaw_verify_receipt` returns `pass` only for receipts signed by one of them; otherwise an intact receipt is `integrity_only`. The tool has no argument for this. |
| `SVA_OAW_ALLOW_UNPINNED=1` | Lets any signer `pass` (demos only). |
| `SVA_OAW_SIGNING_SEED_HEX` or `SVA_OAW_SIGNING_SEED_FILE` | 32-byte seed (64 hex characters) for the key that signs attestations. Without it, the server uses a random key for the life of the process. |
| `SVA_OAW_MINT_PREAPPROVED=1` | Lets `oaw_mint_attestation` sign without asking, for clients that cannot ask the human. |
| `SVA_OAW_APPROVAL_TIMEOUT_MS` | How long to wait for the human's answer (default 10 minutes). |

`oaw_mint_attestation` asks the human to approve the exact action and data through MCP elicitation
(`elicitation/create`, protocol 2025-06-18) before it signs. It refuses when the human declines, when no answer comes,
or when the client does not support elicitation and the operator has not set `SVA_OAW_MINT_PREAPPROVED=1`.
