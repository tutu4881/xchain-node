// xchain · nicks: rules, fee, buying and selling
//
// A nick lives in the `nick` field of an ordinary X — so the nick and the tokens move TOGETHER, in one action:
//
//   claim  { op:'claim', name }                the X carries exactly 1 XPC to the network wallet (feeAddress)
//   buy    { op:'buy', name, price, give,      the X carries exactly `price` tokens to the seller;
//            buyer, expires, seller, sig }     sig — the seller's signature over the offer
//
// The seller's offer is a document signed by the seller outside the chain:
//   «I sell @name for price units [to buyer | to anyone], [I also get your nick give], valid until expires»
// The network takes 0.5 % of the seller's proceeds at the seal (the fee goes to feeAddress).
// The buyer puts the offer into their X. A seal applies the X entirely or not at all:
// the seller gets the tokens IF AND ONLY IF the buyer gets the nick. Cheating is impossible:
//   • change the price/buyer/deadline — the seller's signature becomes invalid
//   • pay less — the X does not match the offer
//   • sell to two — the first sealed one gets the nick, the second X is rejected entirely (the tokens stay with the buyer)
//   • the seller managed to change the nick — the offer is no longer valid
//
// Rules so bots do not grab nicks: 1 XPC for each new nick, a short nick needs more work,
// no more than perSeal new nicks per seal.

import { hash, canon, isPub, isAddress, verifySig, addressOf } from './crypto.mjs';
import { isRangeList } from './ranges.mjs';
import { xpc } from './params.mjs';

export const NICK_RE = /^[a-z0-9_]{1,32}$/;
// Burn address: no key gives this address (a hash preimage would be needed) — tokens disappear there forever.
export const BURN_ADDRESS = 'x' + '0'.repeat(48);
// Reserved nicks are kept as hashes «h:» + the first 32 hex of sha384('xchain/nick/v1|' + nick): the list is not
// readable from the code or from the node's API, but anyone can check a given nick. A config may still list plain
// nicks (older networks) — they are turned into the same hashes, so the rule is identical either way.
export const nickHash = (nick) => 'h:' + hash('xchain/nick/v1|' + nick).slice(0, 32);
export const hashReserved = (list) => [...new Set((list ?? []).map((e) => (typeof e === 'string' && /^h:[0-9a-f]{32}$/.test(e) ? e : nickHash(normalizeNick(e)))))];
export const DEFAULT_RESERVED = ['h:faa41c792e433f16b7226ccad15b4c87', 'h:b26bae375c059574e4df43ba064d5a91', 'h:4cb2bf63f765336bdb9d6c19378aa1ef', 'h:98ded5969d48334c0b985dcdab7c49f9', 'h:c7bfd4790dfe7e5276613cccfd599e37', 'h:841b4f4eef852fed0b2e10939fb9e314', 'h:c86be144077f3389128346f8d6528bbd', 'h:b3b932a391e07441cbc09dbf9e23dbe2', 'h:1a689aaea0d85b2c10ef7ec883b00ce7', 'h:fe524ad561af13f5ec2d61f1af8ab7b2', 'h:ac7f3ea688ea88cf9804202688eabec9', 'h:5bdd502273ea4e91b23776b8ccc18295', 'h:cdf010d05160b4d41fb88d97a64ae49f', 'h:4d69dc2dc2423ba7a78ee8f2602899ac'];

// "@Olena" → "olena"; throws an error explaining what is wrong.
export function normalizeNick(s) {
  const nick = String(s ?? '').trim().replace(/^@/, '').toLowerCase();
  if (!nick) throw new Error('the nick is empty');
  if (nick.length > 32) throw new Error('a nick is at most 32 characters');
  if (!NICK_RE.test(nick)) throw new Error(`a nick may use only a–z, 0–9 and _ (got «${nick}»)`);
  return nick;
}

export function nickRules(config = {}) {
  return {
    reserved: new Set(hashReserved(config.reservedNicks ?? DEFAULT_RESERVED)), // hashes: check with reserved.has(nickHash(name))
    reservedOwner: config.reservedOwner ?? config.genesis?.to ?? null,
    extraWork: { short: 8, mid: 4, long: 0, ...(config.nickWork ?? {}) }, // work bits above the usual: 1–2 / 3–5 / 6+ characters
    perSeal: config.nickPerSeal ?? 10,
  };
}

export function nickExtraWork(nick, rules) {
  const n = [...nick].length;
  return n <= 2 ? rules.extraWork.short : n <= 5 ? rules.extraWork.mid : rules.extraWork.long;
}

// ───────────── the seller's offer ─────────────

// ver — the nick's «version» at signing time: grows each time the nick changes owner. Audit: without it an old
// «to anyone» offer became valid again if the seller ever bought the nick back.
const offerDigest = (net, o) => hash(canon({ kind: 'xchain/nick-offer', net, name: o.name, price: o.price, give: o.give, buyer: o.buyer, expires: o.expires, ver: o.ver }));

// The seller signs an offer. buyer = an address or null (anyone), give = the buyer's nick on top, or null.
export function makeOffer(kp, { net, name, price, give = null, buyer = null, expires, ver = 0 }) {
  const o = { name: normalizeNick(name), price, give: give === null ? null : normalizeNick(give), buyer, expires, ver };
  return { ...o, seller: kp.pub, sig: kp.sign(offerDigest(net, o)) };
}

// ───────────── checking the nick field of an X (without knowledge of the network state) ─────────────
// Returns the problem text or null.
export function nickFieldProblem(x, outputCount, net) {
  const n = x.nick;
  if (n === null) return null;
  if (!n || typeof n !== 'object' || Array.isArray(n)) return 'nick field is damaged';
  if (x.lock !== null) return 'a nick and stake cannot be combined in one X';
  if (typeof n.name !== 'string' || !NICK_RE.test(n.name)) return 'nick not allowed: only a–z, 0–9, _ (1–32)';
  if (n.op === 'claim') {
    if (Object.keys(n).sort().join(',') !== 'name,op') return 'nick field is damaged';
    return null; // whom to pay and how much — the node checks against the network rules (params.mjs)
  }
  if (n.op === 'buy') {
    if (Object.keys(n).sort().join(',') !== 'buyer,expires,give,name,op,price,seller,sig,ver') return 'nick field is damaged';
    if (!Number.isSafeInteger(n.ver) || n.ver < 0) return 'offer is damaged';
    if (!isPub(n.seller) || !Number.isSafeInteger(n.price) || n.price < 1 || !Number.isSafeInteger(n.expires)) return 'offer is damaged';
    if (n.give !== null && (typeof n.give !== 'string' || !NICK_RE.test(n.give))) return 'offer is damaged';
    if (n.buyer !== null && !isAddress(n.buyer)) return 'offer is damaged';
    if (!verifySig(n.seller, offerDigest(net, n), n.sig)) return 'the seller\'s signature over the offer is invalid (was it changed?)';
    if (x.to !== addressOf(n.seller)) return 'payment must go to the seller';
    if (outputCount !== n.price) return `price ${xpc(n.price)}, but the transfer has ${xpc(outputCount)}`;
    if (n.buyer !== null && n.buyer !== addressOf(x.from)) return 'the offer is not for this buyer';
    if (x.time > n.expires) return 'the offer has expired';
    return null;
  }
  return 'unknown nick action';
}

// For a wallet/node: how many work bits an X needs (more if it takes a short nick).
export function xWork(x, baseWork, rules) {
  return x.nick?.op === 'claim' ? baseWork + nickExtraWork(x.nick.name, rules) : baseWork;
}

export { isRangeList };
