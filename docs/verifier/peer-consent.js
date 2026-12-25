// What button 4 may share with a peer site, and when.
//
// Button 4 first works out what would cross: the private context goes through filterPrivateContext, so only
// fields named in allowed_sly_data_fields can cross, and never a credential or a secret. If nothing would cross,
// there is nothing to agree to. Otherwise the page shows a card that names the peer origin and each field, and
// nothing counts as shared until a person presses Share. Deny shares nothing. The decision is never made here:
// it comes only from the press.
//
// Pure functions with WebCrypto only, so the same code runs in the browser and in Node's tests.

import { canonical, sha256Hex } from './receipt-verify.js';
import { filterPrivateContext } from './private-context.js';

const te = new TextEncoder();

function peerOriginOf(peerNetworkUrl) {
  let url;
  try {
    url = new URL(String(peerNetworkUrl));
  } catch {
    return null;
  }
  if (url.protocol !== 'https:') return null;
  return url.origin;
}

// Fingerprint of what the proposal was built from, so Share can tell if any of it changed while the card was open.
function shareDigest({ peerNetworkUrl, slyData, allowedFields }) {
  return sha256Hex(te.encode(canonical({ peerNetworkUrl: String(peerNetworkUrl), slyData, allowedFields })));
}

// Button 4: say what would cross and to whom. Never shares anything.
export async function proposePeerShare({ peerNetworkUrl, slyData, allowedFields }) {
  const peerOrigin = peerOriginOf(peerNetworkUrl);
  if (!peerOrigin) return { ok: false, reason: 'The peer address is not a valid https address, so nothing can be shared with it.' };
  const allow = Array.isArray(allowedFields) ? allowedFields : [];
  const { forwarded, withheld, reasons } = filterPrivateContext(slyData, allow);
  const fields = Object.keys(forwarded);
  const proposal = {
    peerOrigin,
    peerNetworkUrl: String(peerNetworkUrl),
    fields,
    withheld: [...withheld],
    reasons: { ...reasons },
    digest: await shareDigest({ peerNetworkUrl, slyData, allowedFields: allow }),
  };
  return { ok: true, needsConsent: fields.length > 0, proposal };
}

// At Share: rebuild what would cross from the data as it is now. The proposal must still match, and the
// person's press is the only consent.
export async function approvePeerShare({ proposal, peerNetworkUrl, slyData, allowedFields }) {
  if (!proposal) return { ok: false, reason: 'Nothing is waiting to be shared.' };
  const allow = Array.isArray(allowedFields) ? allowedFields : [];
  if (proposal.digest !== await shareDigest({ peerNetworkUrl, slyData, allowedFields: allow })) {
    return { ok: false, reason: 'The peer, the data or the allowed fields changed while the card was open. Press button 4 again.' };
  }
  const { forwarded } = filterPrivateContext(slyData, allow);
  return { ok: true, peerOrigin: proposal.peerOrigin, forwarded, consent: { givenBy: 'person', fields: [...proposal.fields] } };
}

// The text the card shows: who would get what. Values are not shown, only field names.
export function describePeerShare(proposal) {
  return [
    'Peer site: ' + proposal.peerOrigin,
    'Fields that would be shared: ' + proposal.fields.join(', '),
    'Kept on this page: ' + (proposal.withheld.length ? proposal.withheld.join(', ') : 'nothing'),
  ].join('\n');
}
