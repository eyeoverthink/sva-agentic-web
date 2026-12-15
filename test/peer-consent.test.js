// M3: button 4 asks before anything crosses to a peer site. It names the peer origin and the fields, shares
// nothing on Deny, and refuses if anything changed while the card was open.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { proposePeerShare, approvePeerShare, describePeerShare } from '../docs/runtime/peer-consent.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PEER = 'https://eyeoverthink.github.io/sva-forge-guard/';
const SLY = Object.freeze({
  visitor_byok_key: 'sk-ant-USER-SECRET-NEVER-SHARED',
  private_ssn: '123-45-6789',
  public_correlation_tag: 'oaw-demo-01',
});
const ALLOW = ['public_correlation_tag', 'visitor_byok_key'];

test('with the published network (nothing allowed) nothing would cross, so no consent is asked', async () => {
  const network = JSON.parse(fs.readFileSync(path.join(ROOT, 'docs/sva_verifier_hub.network.json'), 'utf8'));
  const res = await proposePeerShare({ peerNetworkUrl: PEER, slyData: SLY, allowedFields: network.commondefs.allowed_sly_data_fields });
  assert.equal(res.ok, true);
  assert.equal(res.needsConsent, false);
  assert.deepEqual(res.proposal.fields, []);
  assert.deepEqual(res.proposal.withheld.sort(), Object.keys(SLY).sort());
});

test('a proposal names the peer origin and only the fields that would cross, with no values', async () => {
  const res = await proposePeerShare({ peerNetworkUrl: PEER, slyData: SLY, allowedFields: ALLOW });
  assert.equal(res.ok, true);
  assert.equal(res.needsConsent, true);
  assert.equal(res.proposal.peerOrigin, 'https://eyeoverthink.github.io');
  assert.deepEqual(res.proposal.fields, ['public_correlation_tag']);
  assert.ok(res.proposal.withheld.includes('visitor_byok_key'), 'an allow-listed key is still withheld');
  const text = JSON.stringify(res.proposal) + describePeerShare(res.proposal);
  for (const value of Object.values(SLY)) assert.ok(!text.includes(value), `proposal must not carry the value ${value}`);
});

test('the card text names the peer origin and each field', async () => {
  const { proposal } = await proposePeerShare({ peerNetworkUrl: PEER, slyData: SLY, allowedFields: ALLOW });
  const text = describePeerShare(proposal);
  assert.match(text, /Peer site: https:\/\/eyeoverthink\.github\.io/);
  assert.match(text, /Fields that would be shared: public_correlation_tag/);
  assert.match(text, /Kept on this page: .*visitor_byok_key/);
});

test('Share on an unchanged proposal forwards only the named fields', async () => {
  const { proposal } = await proposePeerShare({ peerNetworkUrl: PEER, slyData: SLY, allowedFields: ALLOW });
  const res = await approvePeerShare({ proposal, peerNetworkUrl: PEER, slyData: SLY, allowedFields: ALLOW });
  assert.equal(res.ok, true);
  assert.deepEqual({ ...res.forwarded }, { public_correlation_tag: 'oaw-demo-01' });
  assert.deepEqual(res.consent, { givenBy: 'person', fields: ['public_correlation_tag'] });
});

test('Share refuses when the data, the allowed fields or the peer changed while the card was open', async () => {
  const { proposal } = await proposePeerShare({ peerNetworkUrl: PEER, slyData: SLY, allowedFields: ALLOW });
  const changes = [
    { peerNetworkUrl: PEER, slyData: { ...SLY, public_correlation_tag: 'other' }, allowedFields: ALLOW },
    { peerNetworkUrl: PEER, slyData: { ...SLY, extra_tag: 'x' }, allowedFields: [...ALLOW, 'extra_tag'] },
    { peerNetworkUrl: 'https://attacker.example/', slyData: SLY, allowedFields: ALLOW },
  ];
  for (const now of changes) {
    const res = await approvePeerShare({ proposal, ...now });
    assert.equal(res.ok, false);
    assert.equal(res.forwarded, undefined);
  }
});

test('Share with nothing pending shares nothing', async () => {
  const res = await approvePeerShare({ proposal: null, peerNetworkUrl: PEER, slyData: SLY, allowedFields: ALLOW });
  assert.equal(res.ok, false);
  assert.equal(res.forwarded, undefined);
});

test('a peer address that is not https is refused', async () => {
  for (const bad of ['http://eyeoverthink.github.io/', 'javascript:alert(1)', 'not a url', '', null]) {
    const res = await proposePeerShare({ peerNetworkUrl: bad, slyData: SLY, allowedFields: ALLOW });
    assert.equal(res.ok, false, String(bad));
  }
});

test('the page wires button 4 to the consent card and never forwards from the button itself', () => {
  const html = fs.readFileSync(path.join(ROOT, 'docs/index.html'), 'utf8');
  for (const id of ['peerConsentCard', 'peerConsentSummary', 'btn-peer-share', 'btn-peer-deny']) assert.match(html, new RegExp(`id="${id}"`));
  const js = fs.readFileSync(path.join(ROOT, 'docs/runtime/oaw-runtime.js'), 'utf8');
  const start = js.indexOf("getElementById('btn-peer-consent')");
  const end = js.indexOf("getElementById('btn-peer-share')");
  assert.ok(start > 0 && end > start);
  const button4 = js.slice(start, end);
  assert.doesNotMatch(button4, /approvePeerShare|filterPrivateContext/);
  assert.doesNotMatch(button4, /forwardedToPeer: (?!\{\})/);
});
