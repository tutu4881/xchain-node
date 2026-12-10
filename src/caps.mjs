// xchain · what the chain opens to a service, by the rank of its head
//
// A service's «type» is the rank of its head: II (CONSUL), III (PRAEFECTUS), IV (TRIBUNUS). A lower number is a higher
// type, and a higher type gets everything a lower one has. Each capability below names the lowest type that has it.
// On top of that IMPERATOR can grant one service single capabilities of a higher type (rank op `caps`) and take them back.
// A suspended or closed service has no capabilities. People without a service lose nothing: transfers, stake, votes
// and nicks do not depend on any of this.
//
// Switched on from protocol version CAPS_VERSION; before that the network works exactly as before.

// rank numbers as in ranks.mjs (not imported: ranks.mjs imports this file)
const CONSUL = 2, PRAEFECTUS = 3, TRIBUNUS = 4;

export const CAPS_VERSION = 3;

export const CAPS = {
  'token.issue': PRAEFECTUS,     // the service issues its own tokens (symbol tagged with the service)
  'token.launchpad': CONSUL,     // the service lets its users (any nick) issue tokens under its tag
  'rand': PRAEFECTUS,            // fair randomness for games and draws — not enforced yet
  'escrow.arbiter': PRAEFECTUS,  // the service is the arbiter of deals — not enforced yet
  'messenger': PRAEFECTUS,       // the service runs a messenger relay (rank op relay); users pick it in their profile
  'merchant': PRAEFECTUS,        // subscriptions, refunds, payouts — stage 2
  'contracts.template': PRAEFECTUS, // template contracts — stage 4
  'members': CONSUL,             // account registry and own roles — stage 3
  'contracts.own': CONSUL,       // own contracts — stage 6
};
export const CAP_NAMES = Object.keys(CAPS);
export const MAX_GRANTS = CAP_NAMES.length;
export const TIER_NAMES = { [CONSUL]: 'II', [PRAEFECTUS]: 'III', [TRIBUNUS]: 'IV' };

// The type of an active service (2 | 3 | 4), or null.
export function tierOf(ranks, sid) {
  const s = ranks?.services.get(sid);
  if (!s || s.status !== 'active' || !s.head) return null;
  const r = ranks.ranks.get(s.head);
  return r && r.service === sid ? r.rank : null;
}

export function hasCap(ranks, sid, cap) {
  if (!(cap in CAPS)) return false;
  const tier = tierOf(ranks, sid);
  if (tier === null) return false;
  return tier <= CAPS[cap] || (ranks.services.get(sid).caps ?? []).includes(cap);
}

// All capabilities of a service now: { cap: 'type' | 'grant' }.
export function capsOf(ranks, sid) {
  const tier = tierOf(ranks, sid);
  if (tier === null) return {};
  const grants = ranks.services.get(sid).caps ?? [];
  const out = {};
  for (const c of CAP_NAMES) if (tier <= CAPS[c]) out[c] = 'type'; else if (grants.includes(c)) out[c] = 'grant';
  return out;
}

export const isHeadOf = (ranks, sid, address) => tierOf(ranks, sid) !== null && ranks.services.get(sid).head === address;
