// xchain · service tokens
//
// Anyone with a nick can issue their own token: loyalty points, tickets, shares, game currency — anything.
// XPC stays the network's money; a token is a record of «who has how much» (not numbered units like XPC).
//
// An action is a signed object with work: { v: 1, kind: 'token', net, from, op, a, time, z, u, i }
//   create a: { symbol, name, decimals, supply, max, mintable } — from the issuer; token id = z.slice(0, 16)
//             supply — straight to the issuer's account; max — the cap (null — no cap, if mintable)
//             fee: tokenFee XPC (network rule, 10 XPC) — the seal burns it from free XPC and mints it to the network wallet
//   mint   a: { id, to, amount }        — only the issuer and only while mintable; not above max
//   send   a: { id, to, amount, memo }  — the holder of the units; memo — reference (as in an XPC transfer)
//   burn   a: { id, amount }            — the holder burns their own
//   freeze a: { id }                    — the issuer turns minting off forever (mintable → false)
//
// Atomic swaps (protocol version 2 and up). An asset is 'XPC' or a token id.
//   offer  a: { give, giveAmount, want, wantAmount, to, until } — the maker locks what they give; to: one taker or null (anyone)
//   take   a: { id }   — id = z of the offer. In ONE seal: the taker's want goes to the maker, the maker's locked give goes
//                        to the taker. If anything is missing (filled, cancelled, expired, not enough), nothing moves.
//   cancel a: { id }   — the maker takes back what is still locked
// XPC is locked the way escrow does it: the seal burns the units and later issues the same amount (mint.outs, counted in rec).
// Full fills only. Nobody — not a service, not the network owner — holds anyone's coins in between.
// Amounts are integers in the smallest units (decimals — only for display), up to 2^53 − 1.
// A token symbol is unique in the network (first come), so nobody issues a «second XPC» or someone else's symbol.

import { hash, canon, isHash, isPub, isAddress, verifySig, addressOf } from './crypto.mjs';
import { XError, hasWork, doWork } from './x.mjs';
import { count, normalize } from './ranges.mjs';

const bad = (m) => { throw new XError(m); };
export const TOKEN_TTL = 10 * 60_000;
export const MAX_TOKENS = 100_000;
export const SWAP_VERSION = 2;                 // swaps are valid from this protocol version on
export const MAX_OFFER_DAYS = 90;
export const MAX_OPEN_OFFERS = 100_000;
export const MAX_OFFERS_PER_MAKER = 100;
const OPS = ['create', 'mint', 'send', 'burn', 'freeze', 'offer', 'take', 'cancel'];
const SWAP_OPS = new Set(['offer', 'take', 'cancel']);
const ARGS = { create: ['decimals', 'max', 'mintable', 'name', 'supply', 'symbol'], mint: ['amount', 'id', 'to'], send: ['amount', 'id', 'memo', 'to'], burn: ['amount', 'id'], freeze: ['id'],
  offer: ['give', 'giveAmount', 'to', 'until', 'want', 'wantAmount'], take: ['id'], cancel: ['id'] };
const KEYS = ['v', 'kind', 'net', 'from', 'op', 'a', 'time', 'z', 'u', 'i'].sort().join(',');
const CONTROL = /[\u0000-\u001f\u007f-\u009f​-‏‪-‮⁦-⁩]/;
const RESERVED = new Set(['XPC', 'XCHAIN', 'XPX', 'BTC', 'ETH', 'USD', 'USDT', 'USDC', 'EUR', 'UAH']);
const bodyOf = (o) => ({ v: o.v, kind: o.kind, net: o.net, from: o.from, op: o.op, a: o.a, time: o.time });
const isId = (s) => typeof s === 'string' && /^[0-9a-f]{16}$/.test(s);
const isAmount = (n) => Number.isSafeInteger(n) && n >= 1;
const isAsset = (s) => s === 'XPC' || isId(s);
export const isSwapOp = (o) => Boolean(o && o.kind === 'token' && SWAP_OPS.has(o.op));

export const isTokenOp = (o) => Boolean(o && typeof o === 'object' && o.kind === 'token');
export const tokenIdOf = (createZ) => createZ.slice(0, 16);
export const emptyTokens = () => ({ tokens: new Map(), balances: new Map() });
// offers appear in the state only once the first offer is made (older checkpoints and digests stay as they were)
export const copyTokens = (st) => ({ tokens: new Map(st.tokens), balances: new Map(st.balances), ...(st.offers ? { offers: new Map(st.offers) } : {}) });
export const offersOf = (st) => st.offers ?? new Map();
// XPC locked in open offers (counted apart from circulating, like escrow)
export const lockedInOffers = (st) => [...offersOf(st).values()].filter((x) => x.status === 'open' && x.give === 'XPC').reduce((n, x) => n + x.giveAmount, 0);
const bkey = (id, who) => `${id}|${who}`;
export const balanceOf = (st, id, who) => st.balances.get(bkey(id, who)) ?? 0;

export function makeTokenOp(kp, { net, op, a, time = Date.now() }, work) {
  const body = { v: 1, kind: 'token', net, from: kp.pub, op, a, time };
  const z = hash(canon(body));
  return { ...body, z, u: kp.sign(z), i: doWork(z, work) };
}

export function checkTokenOp(o, work) {
  if (!isTokenOp(o) || Array.isArray(o) || Object.keys(o).sort().join(',') !== KEYS) bad('token action is damaged');
  if (o.v !== 1 || !isHash(o.net) || !isPub(o.from) || !Number.isSafeInteger(o.time) || o.time < 0) bad('token action is damaged');
  if (!OPS.includes(o.op)) bad('unknown token action');
  const a = o.a;
  if (!a || typeof a !== 'object' || Array.isArray(a) || Object.keys(a).sort().join(',') !== ARGS[o.op].join(',')) bad(`action ${o.op}: fields ${ARGS[o.op].join(', ')}`);
  if (o.op === 'create') {
    if (typeof a.symbol !== 'string' || !/^[A-Z][A-Z0-9]{1,9}$/.test(a.symbol)) bad('symbol — 2–10 capital Latin letters and digits, starting with a letter');
    if (RESERVED.has(a.symbol)) bad(`symbol ${a.symbol} is reserved`);
    if (typeof a.name !== 'string' || !a.name.trim() || [...a.name].length > 40 || CONTROL.test(a.name)) bad('name — 1–40 characters, no invisible ones');
    if (!Number.isSafeInteger(a.decimals) || a.decimals < 0 || a.decimals > 8) bad('decimal places — from 0 to 8');
    if (!Number.isSafeInteger(a.supply) || a.supply < 0) bad('initial supply — an integer ≥ 0');
    if (typeof a.mintable !== 'boolean') bad('mintable — true or false');
    if (a.max !== null && (!Number.isSafeInteger(a.max) || a.max < a.supply || a.max < 1)) bad('cap — an integer not below the initial supply, or null');
    if (!a.mintable && a.supply < 1) bad('without minting the initial supply must be ≥ 1');
  } else if (o.op === 'offer') {
    if (!isAsset(a.give) || !isAsset(a.want)) bad('an asset is XPC or a token id');
    if (a.give === a.want) bad('give and want must be different assets');
    if (!isAmount(a.giveAmount) || !isAmount(a.wantAmount)) bad('amounts are whole units, from 1');
    if (a.to !== null && (!isAddress(a.to) || a.to === addressOf(o.from))) bad('to is another address, or null for anyone');
    if (!Number.isSafeInteger(a.until) || a.until <= o.time || a.until > o.time + MAX_OFFER_DAYS * 86_400_000) bad(`an offer lasts up to ${MAX_OFFER_DAYS} days`);
  } else if (o.op === 'take' || o.op === 'cancel') {
    if (!isHash(a.id)) bad('bad offer id');
  } else {
    if (!isId(a.id)) bad('bad token id');
    if ('to' in a && !isAddress(a.to)) bad('bad address');
    if ('amount' in a && !isAmount(a.amount)) bad('amount — an integer ≥ 1');
    if ('memo' in a && a.memo !== null && (typeof a.memo !== 'string' || [...a.memo].length > 140 || CONTROL.test(a.memo))) bad('reference — up to 140 characters, no invisible ones');
  }
  if (hash(canon(bodyOf(o))) !== o.z) bad('action z does not match its data');
  if (!verifySig(o.from, o.z, o.u)) bad('action signature is invalid');
  if (!hasWork(o.z, o.i, work)) bad('no work');
  return addressOf(o.from);
}

// The smallest k XPC numbers from a set of ranges (as in deals — for the creation fee).
function lowest(ranges, k) {
  const out = [];
  for (const [a, b] of normalize(ranges)) { if (k <= 0) break; const take = Math.min(k, b - a + 1); out.push([a, a + take - 1]); k -= take; }
  return out;
}

// Apply an action to the token state (on a copy). ctx: { L, maturing, work, nickOf, fee, feeAddress, payouts[] }
export function applyToken(o, t, st, ctx) {
  const who = checkTokenOp(o, ctx.work);
  if (o.time > t + 10_000) bad('action from the future');
  if (o.time < t - TOKEN_TTL) bad('action is stale (over 10 min) — sign it again');
  const a = o.a;
  const add = (id, to, n) => { const k = bkey(id, to); const v = (st.balances.get(k) ?? 0) + n; if (!Number.isSafeInteger(v)) bad('amount too large'); st.balances.set(k, v); };
  const take = (id, from, n) => { const k = bkey(id, from); const v = (st.balances.get(k) ?? 0) - n; if (v < 0) bad('not enough tokens'); if (v === 0) st.balances.delete(k); else st.balances.set(k, v); };
  if (o.op === 'create') {
    if (!ctx.nickOf.get(who)) bad('only an account with a nick can issue a token');
    const id = tokenIdOf(o.z);
    if (st.tokens.has(id)) bad('this token already exists');
    if (st.tokens.size >= MAX_TOKENS) bad('too many tokens in the network');
    for (const tk of st.tokens.values()) if (tk.symbol === a.symbol) bad(`symbol ${a.symbol} is already taken`);
    // fee: burn fee of the issuer's free XPC, mint the same amount to the network wallet
    if (ctx.fee > 0) {
      const free = ctx.L.unspent(who).filter((u) => !u.lock && !ctx.maturing(u.parent));
      if (free.reduce((s, u) => s + count(u.ranges), 0) < ctx.fee) bad(`issuing a token costs ${ctx.fee / 1000} XPC — not enough free XPC`);
      let left = ctx.fee;
      for (const u of free) { if (left <= 0) break; const part = lowest(u.ranges, left); ctx.L.burn(u.parent, part, o.z); left -= count(part); }
      ctx.payouts.push({ kind: 'token-fee', id, to: ctx.feeAddress, amount: ctx.fee });
    }
    st.tokens.set(id, { id, symbol: a.symbol, name: a.name.trim(), decimals: a.decimals, issuer: who, supply: a.supply, max: a.max, mintable: a.mintable, created: t });
    if (a.supply > 0) add(id, who, a.supply);
    return { op: 'create', id };
  }
  if (SWAP_OPS.has(o.op)) return applySwap(o, who, t, st, ctx, add, take);
  const tk = st.tokens.get(a.id) ?? bad('no such token');
  if (o.op === 'mint') {
    if (who !== tk.issuer) bad('only the issuer can mint more');
    if (!tk.mintable) bad('minting of this token is turned off forever');
    if (tk.max !== null && tk.supply + a.amount > tk.max) bad(`over the cap ${tk.max}`);
    if (!Number.isSafeInteger(tk.supply + a.amount)) bad('amount too large');
    st.tokens.set(tk.id, { ...tk, supply: tk.supply + a.amount });
    add(tk.id, a.to, a.amount);
    return { op: 'mint', id: tk.id };
  }
  if (o.op === 'send') {
    if (a.to === who) bad('transfer to yourself');
    take(tk.id, who, a.amount);
    add(tk.id, a.to, a.amount);
    return { op: 'send', id: tk.id };
  }
  if (o.op === 'burn') {
    take(tk.id, who, a.amount);
    st.tokens.set(tk.id, { ...tk, supply: tk.supply - a.amount });
    return { op: 'burn', id: tk.id };
  }
  if (who !== tk.issuer) bad('only the issuer can turn minting off');
  if (!tk.mintable) bad('minting is already turned off');
  st.tokens.set(tk.id, { ...tk, mintable: false });
  return { op: 'freeze', id: tk.id };
}

// Burn n free XPC units of `who` on the ledger copy (they come back through ctx.payouts).
function lockXpc(ctx, who, n, z) {
  const free = ctx.L.unspent(who).filter((u) => !u.lock && !ctx.maturing(u.parent));
  if (free.reduce((q, u) => q + count(u.ranges), 0) < n) bad('not enough free XPC');
  let left = n;
  for (const u of free) { if (left <= 0) break; const part = lowest(u.ranges, left); ctx.L.burn(u.parent, part, z); left -= count(part); }
}

function applySwap(o, who, t, st, ctx, add, take) {
  if (!((ctx.netVersion ?? 1) >= SWAP_VERSION)) bad(`swaps switch on with protocol version ${SWAP_VERSION}`);
  const a = o.a;
  const offers = st.offers ?? (st.offers = new Map());
  const exists = (asset) => asset === 'XPC' || st.tokens.has(asset) || bad('no such token');
  const pay = (asset, from, to, n, id) => { // from === null: out of the offer's lock
    if (asset === 'XPC') { if (from) lockXpc(ctx, from, n, o.z); ctx.payouts.push({ kind: 'swap', id, to, amount: n }); }
    else { if (from) take(asset, from, n); add(asset, to, n); }
  };
  if (o.op === 'offer') {
    exists(a.give); exists(a.want);
    if (offers.has(o.z)) bad('this offer already exists');
    const open = [...offers.values()].filter((x) => x.status === 'open');
    if (open.length >= MAX_OPEN_OFFERS) bad('too many open offers on the network: try later');
    if (open.filter((x) => x.maker === who).length >= MAX_OFFERS_PER_MAKER) bad(`you already have ${MAX_OFFERS_PER_MAKER} open offers`);
    if (a.give === 'XPC') lockXpc(ctx, who, a.giveAmount, o.z); else take(a.give, who, a.giveAmount);
    offers.set(o.z, { id: o.z, maker: who, give: a.give, giveAmount: a.giveAmount, want: a.want, wantAmount: a.wantAmount, to: a.to, until: a.until, status: 'open', opened: t, closed: null, taker: null });
    return { op: 'offer', id: o.z };
  }
  const x = offers.get(a.id) ?? bad('no such offer');
  if (x.status !== 'open') bad(`the offer is already ${x.status}`);
  if (o.op === 'cancel') {
    if (who !== x.maker) bad('only the maker cancels an offer');
    pay(x.give, null, x.maker, x.giveAmount, x.id);
    offers.set(x.id, { ...x, status: 'cancelled', closed: t });
    return { op: 'cancel', id: x.id };
  }
  if (t >= x.until) bad('the offer has expired');
  if (who === x.maker) bad('you cannot take your own offer');
  if (x.to !== null && who !== x.to) bad('this offer is for another address');
  pay(x.want, who, x.maker, x.wantAmount, x.id);   // taker → maker (throws, and nothing moves, if the taker lacks it)
  pay(x.give, null, who, x.giveAmount, x.id);      // locked give → taker
  offers.set(x.id, { ...x, status: 'filled', closed: t, taker: who });
  return { op: 'take', id: x.id };
}
