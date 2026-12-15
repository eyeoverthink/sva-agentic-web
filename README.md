# SVA Open Agentic Web Node

**An open-source, fail-closed multi-agent trust & verification node built for the [Open Agentic Web Challenge](https://github.com/cognizant-ai-labs/agentic-web), implementing Cognizant AI Lab's Minimum Viable Specification (MVP Profile 0.3), MIT NANDA `AgentFacts` discovery metadata, and Mozilla user-controlled BYOK.**

- **Live Hosted Agentic Web Node:** https://eyeoverthink.github.io/sva-agentic-web/
- **Open-Source Dependency Disclosure:** Built on [`@eyeoverthink/sva-gate@1.0.0`](https://www.npmjs.com/package/@eyeoverthink/sva-gate) (Apache-2.0, also open-source at [`eyeoverthink/sva-gate`](https://github.com/eyeoverthink/sva-gate)).

## Public Open Agentic Web Endpoints (HTTPS + CORS)

| Artifact | Purpose (MVP Profile 0.3 / NANDA) |
| --- | --- |
| [`agent-manifest.json`](./docs/agent-manifest.json) | Declares `sva_verifier_hub`, BYOK isolation policy (`key_disclosed_to_peers: false`), `peer_policy`, `actions.agentTools` (`read` / `irreversible`), and MCP config |
| [`sva_verifier_hub.network.json`](./docs/sva_verifier_hub.network.json) | Declarative JSON multi-agent network (`trust_coordinator` -> `privacy_sentinel`, `receipt_arbiter`, `epistemic_judge`) with `private_context_policy: "deny-by-default"` |
| [`links.json`](./docs/links.json) | Publisher peer-network link map pointing to companion SVA nodes |
| [`.well-known/agent-card.json`](./docs/.well-known/agent-card.json) | A2A Agent Card + MIT NANDA `AgentFacts` passport (`SVA-ER/1`, `OPEG/1`, `SVA-JEV/1`, `AER-1-v0.4`) |

## MVP Profile 0.3 Section 6 Interoperability Checklist

| Spec Requirement | Implementation in `sva-agentic-web` |
| --- | --- |
| **Static JSON network + manifest over HTTPS/CORS** | Served cleanly from `docs/` via GitHub Pages (`.nojekyll` preserves `.well-known/agent-card.json`) |
| **In-browser JS execution + Pluggable Inference / BYOK** | [oaw-runtime.js](./docs/runtime/oaw-runtime.js) defaults to zero-network local deterministic verification and supports origin-only BYOK (OpenAI / Mozilla Otari compatible) in `localStorage` |
| **Cross-site consent & `sly_data` private context isolation** | `filterPrivateContext()` enforces deny-by-default scrubbing: only fields named in `allowed_sly_data_fields` can cross, and never one whose name (at any depth) looks like a credential or whose value looks like a secret or SSN. `#btn-peer-consent` then names the peer origin and each field that would cross, and shares nothing until you press Share (`docs/runtime/peer-consent.js`) |
| **Human-owned irreversible writes** | `publish_signed_attestation` (`effect: "irreversible"`) is offered only after button 1 passed every check on the same inputs; the attestation carries that evidence (input digest, receipt check, claim audit), and `operatorApproved` is set only when a person presses Approve. It opens an explicit confirmation UI card before minting a complete `SVA-ER/1` receipt with the page's WebCrypto Ed25519 key. The receipt stays on the page (nothing is published); Copy or Download it and check it in **2c** or with sva-gate, pinned to the signer key shown with it |
| **Negative safety & budget gates** | `evaluateNavigationGuard()` & `#btn-safety-checks` block malformed networks, cycles (`A->B->A`), over-budget hops, and unapproved origins |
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

## `< 2m` Demo Video Walkthrough Script

1. Open `https://eyeoverthink.github.io/sva-agentic-web/` and highlight the live `CONFORMANT · worldwide-agentic-web-mvp-0.3 · NANDA AgentFacts ready` banner plus the 4 public JSON endpoints.
2. Run **1. Run 3-Agent Graph** to show `trust_coordinator` sealing split-token PII/stego inside `<untrusted>` before auditing claims and minting a WebCrypto Ed25519 receipt.
3. Run **2a / 2b** (`SVA-ER/1` + IETF `AER-1 v0.4` interop), **3. Propose Irreversible Attestation** (it refuses while button 1's last run on the current inputs did not pass, and the sample peer payload hides a character on purpose, so replace it with plain text and run button 1 again to see the human confirmation card), **4. Ask Before Sharing with a Peer** (with the published network nothing is allowed to cross, so it says so and asks nothing; when a field is allowed it shows a card naming the peer and the fields, and Don't share sends nothing), and **5. Section 6 Attack Suite** failing closed.
