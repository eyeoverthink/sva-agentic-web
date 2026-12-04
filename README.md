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
| **Cross-site consent & `sly_data` private context isolation** | `filterPrivateContext()` & `#btn-peer-consent` enforce deny-by-default scrubbing (`visitor_byok_key` & private PII never leave origin) |
| **Human-owned irreversible writes** | `publish_signed_attestation` (`effect: "irreversible"`) opens an explicit confirmation UI card before minting a WebCrypto Ed25519 receipt |
| **Negative safety & budget gates** | `evaluateNavigationGuard()` & `#btn-safety-checks` block malformed networks, cycles (`A->B->A`), over-budget hops, and unapproved origins |
| **Cross-format cryptographic receipts & MCP** | Verifies both `SVA-ER/1` and IETF `AER-1` v0.4 receipts and exposes 5 tools via [oaw-sva-mcp.mjs](./mcp/oaw-sva-mcp.mjs) |

## What "verified" means here

A receipt is **verified** only when it is intact **and** signed by an Ed25519 key you name (`expectedPublicKeys` in
`verifyAgentReceipt` and the `oaw_verify_receipt` MCP tool; the "Trusted public key" box on the page). An intact receipt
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

## `< 2m` Demo Video Walkthrough Script

1. Open `https://eyeoverthink.github.io/sva-agentic-web/` and highlight the live `CONFORMANT · worldwide-agentic-web-mvp-0.3 · NANDA AgentFacts ready` banner plus the 4 public JSON endpoints.
2. Run **1. Run 3-Agent Graph** to show `trust_coordinator` sealing split-token PII/stego inside `<untrusted>` before auditing claims and minting a WebCrypto Ed25519 receipt.
3. Run **2a / 2b** (`SVA-ER/1` + IETF `AER-1 v0.4` interop), **3. Propose Irreversible Attestation** (showing human confirmation gating), **4. Peer Consent & `sly_data` Scrub**, and **5. Section 6 Attack Suite** failing closed.
