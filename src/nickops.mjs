// xchain · nick actions for a wallet (the CLI and wallet.mjs use them the same way)
//
//   buildClaim — take a nick: an X of 1 XPC to the network wallet + { op:'claim' }
//   makeOffer  — the seller signs an offer (see nick.mjs)
//   buildBuy   — buy: an X of `price` tokens to the seller + the signed offer inside

import { buildX } from './lattice.mjs';
import { normalizeNick, nickRules, xWork } from './nick.mjs';
import { addressOf } from './crypto.mjs';
import { count, normalize } from './ranges.mjs';
import { MAIN, xpc } from './params.mjs';
import { MAX_MOVES } from './x.mjs';

// Free confirmed tokens of a wallet (not staked, not «maturing»).
export const freeOf = (acc) => acc.unspent.filter((u) => u.final && !u.lock && !u.maturing);

// n units from what is there: largest pieces first (so the X has as few parents as possible).
// Returns ranges, or null if there is not enough.
export function pickUnits(unspent, n) {
  const out = [];
  let parents = 0;
  for (const u of [...unspent].sort((a, b) => count(b.ranges) - count(a.ranges))) {
    if (n <= 0) break;
    if (++parents > MAX_MOVES) throw new Error(`the amount is spread over too many small pieces (> ${MAX_MOVES}); send part of it to yourself first`);
    for (const [a, b] of u.ranges) {
      if (n <= 0) break;
      const take = Math.min(n, b - a + 1);
      out.push([a, a + take - 1]);
      n -= take;
    }
  }
  return n > 0 ? null : normalize(out);
}
const pick = pickUnits;

// work — the base difficulty the node asks for now (GET /work); by default — from the network config.
export function buildClaim(kp, cfg, acc, nick, work0 = cfg.work) {
  const name = normalizeNick(nick);
  const free = freeOf(acc);
  const fee = cfg.rules?.nickFee ?? MAIN.nickFee;
  const tokens = pick(free, fee);
  if (!tokens) throw new Error(`a nick costs ${xpc(fee)}, and there is not that much confirmed free XPC`);
  const op = { op: 'claim', name };
  const work = xWork({ nick: op }, work0, nickRules(cfg));
  const t0 = Date.now();
  const x = buildX(kp, { net: cfg.genesis.z, work, head: acc.head, unspent: free }, cfg.feeAddress ?? cfg.genesis.to, tokens, { hold: 0, nick: op });
  return { x, work, ms: Date.now() - t0 };
}

export function buildBuy(kp, cfg, acc, offer, work0 = cfg.work) {
  const free = freeOf(acc);
  const tokens = pick(free, offer.price);
  if (!tokens) throw new Error(`the price is ${xpc(offer.price)}, and there is less confirmed free XPC`);
  const op = { op: 'buy', name: offer.name, price: offer.price, give: offer.give, buyer: offer.buyer, expires: offer.expires, ver: offer.ver, seller: offer.seller, sig: offer.sig };
  const x = buildX(kp, { net: cfg.genesis.z, work: work0, head: acc.head, unspent: free }, addressOf(offer.seller), tokens, { hold: 0, nick: op });
  return { x };
}

// An offer is easy to pass on as text: one base64 line.
export const offerToText = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
export const offerFromText = (s) => JSON.parse(Buffer.from(String(s).trim(), 'base64url').toString('utf8'));
