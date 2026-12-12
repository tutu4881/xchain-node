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
// Open protocol (version 3 and up): there are no ranks and no permissions. Anyone with a nick does everything;
// what holds back spam is a refundable deposit of XPC (network rules tokenDeposit, padDeposit, relayDeposit):
//   create  — the issuer locks tokenDeposit; retire a: { id } gives it back once the issuer holds the whole supply
//             (the token is then removed). Symbols of plain tokens stay unique in the network.
//   lpcfg   a: { service: padIdOf(owner), feeBps, authorBps } — opens (first time: locks padDeposit) or retunes
//             the owner's launchpad; launch a.service names the pad; its fees go to the pad owner.
//   lpclose a: { service } — the owner closes the pad and gets the deposit back (its tokens then trade with no pad fee).
//   relay   a: { url } — opens (locks relayDeposit) or moves the owner's messenger relay; url '' closes it (refund).
//             Relay id = padIdOf(owner); a profile names it in msg.relay.
// Shared payments (version 3 and up):
//   split   a: { to, goal, parts, until, memo } — a collection for address to. parts: [{ who, amount }] — a fixed list
//             (each pays exactly their part, goal = the sum), or null — anyone chips in until goal is reached.
//   chip    a: { id, amount } — pay in (locked by the network). When the total reaches goal, all of it goes to «to».
//   unsplit a: { id } — the creator cancels: everyone gets their money back.
//   If until passes before the goal is reached, the seal returns every payment by itself (nobody has to ask).
//
// (An earlier design — service tokens under ranks, src/caps.mjs — never went live and is replaced by the above.)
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
import { CAPS_VERSION } from './caps.mjs'; // = 3, the open protocol
import { newCurve, quoteBuy, quoteSell, quoteSwap, DEFAULT_CFG, MAX_FEE_BPS, MAX_CURVES, SUPPLY, POOL_TOKENS, DECIMALS } from './launch.mjs';

const bad = (m) => { throw new XError(m); };
export const TOKEN_TTL = 10 * 60_000;
export const MAX_TOKENS = 100_000;
export const SWAP_VERSION = 2;                 // swaps are valid from this protocol version on
export const MAX_OFFER_DAYS = 90;
export const MAX_OPEN_OFFERS = 100_000;
export const MAX_OFFERS_PER_MAKER = 100;
const OPS = ['create', 'mint', 'send', 'burn', 'freeze', 'offer', 'take', 'cancel', 'launch', 'buy', 'sell', 'swap', 'lpcfg', 'retire', 'lpclose', 'relay', 'split', 'chip', 'unsplit'];
const OPEN_OPS = new Set(['retire', 'lpclose', 'relay', 'split', 'chip', 'unsplit']);
export const MAX_SPLIT_PARTS = 50;
export const MAX_SPLIT_DAYS = 90;
export const MAX_OPEN_SPLITS = 100_000;
export const MAX_SPLITS_PER_CREATOR = 100;
export const MAX_UNSPLIT_PAYERS = 100;          // the creator cancels a payment with at most this many payers (audit C-3)
// The id of an account's launchpad and of its messenger relay (one of each per account).
export const padIdOf = (address) => hash(`xchain/pad/v1|${address}`).slice(0, 16);
const LAUNCH_OPS = new Set(['launch', 'buy', 'sell', 'swap', 'lpcfg']);
const SWAP_OPS = new Set(['offer', 'take', 'cancel']);
const ARGS = { create: ['decimals', 'max', 'mintable', 'name', 'supply', 'symbol'], mint: ['amount', 'id', 'to'], send: ['amount', 'id', 'memo', 'to'], burn: ['amount', 'id'], freeze: ['id'],
  offer: ['give', 'giveAmount', 'to', 'until', 'want', 'wantAmount'], take: ['id'], cancel: ['id'],
  launch: ['about', 'buy', 'image', 'name', 'service', 'symbol'], buy: ['id', 'minOut', 'xpc'], sell: ['amount', 'id', 'minOut'], swap: ['amount', 'give', 'id', 'minOut'], lpcfg: ['authorBps', 'feeBps', 'service'],
  retire: ['id'], lpclose: ['service'], relay: ['url'], split: ['goal', 'memo', 'parts', 'to', 'until'], chip: ['amount', 'id'], unsplit: ['id'] };
const CREATE_IN_SERVICE = [...ARGS.create, 'service'].sort();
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
export const copyTokens = (st) => ({ tokens: new Map(st.tokens), balances: new Map(st.balances), ...(st.offers ? { offers: new Map(st.offers) } : {}), ...(st.curves ? { curves: new Map(st.curves) } : {}), ...(st.lpcfg ? { lpcfg: new Map(st.lpcfg) } : {}), ...(st.relays ? { relays: new Map(st.relays) } : {}), ...(st.splits ? { splits: new Map(st.splits) } : {}) });
export const relaysOf = (st) => st.relays ?? new Map();
export const splitsOf = (st) => st.splits ?? new Map();
// XPC paid into open shared payments (counted apart from circulating, like escrow)
export const lockedInSplits = (st) => [...splitsOf(st).values()].filter((x) => x.status === 'open').reduce((n, x) => n + x.total - x.paid.slice(0, x.refunded ?? 0).reduce((s, [, v]) => s + v, 0), 0);
export const curvesOf = (st) => st.curves ?? new Map();
export const lpcfgOf = (st, service) => st.lpcfg?.get(service) ?? DEFAULT_CFG;
// XPC held by launchpad curves and pools (counted apart from circulating, like escrow)
export const lockedInLaunch = (st) => [...curvesOf(st).values()].reduce((n, c) => n + (c.status === 'curve' ? c.x : c.pool.x), 0);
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
  const want = o.op === 'create' && a && typeof a === 'object' && 'service' in a ? CREATE_IN_SERVICE : ARGS[o.op];
  if (!a || typeof a !== 'object' || Array.isArray(a) || Object.keys(a).sort().join(',') !== want.join(',')) bad(`action ${o.op}: fields ${want.join(', ')}`);
  if ('service' in a && !isId(a.service)) bad('bad service id');
  if (o.op === 'create' || o.op === 'launch') {
    if (typeof a.symbol !== 'string' || !/^[A-Z][A-Z0-9]{1,9}$/.test(a.symbol)) bad('symbol — 2–10 capital Latin letters and digits, starting with a letter');
    if (RESERVED.has(a.symbol)) bad(`symbol ${a.symbol} is reserved`);
    if (typeof a.name !== 'string' || !a.name.trim() || [...a.name].length > 40 || CONTROL.test(a.name)) bad('name — 1–40 characters, no invisible ones');
  }
  if (o.op === 'create') {
    if (!Number.isSafeInteger(a.decimals) || a.decimals < 0 || a.decimals > 8) bad('decimal places — from 0 to 8');
    if (!Number.isSafeInteger(a.supply) || a.supply < 0) bad('initial supply — an integer ≥ 0');
    if (typeof a.mintable !== 'boolean') bad('mintable — true or false');
    if (a.max !== null && (!Number.isSafeInteger(a.max) || a.max < a.supply || a.max < 1)) bad('cap — an integer not below the initial supply, or null');
    if (!a.mintable && a.supply < 1) bad('without minting the initial supply must be ≥ 1');
  } else if (LAUNCH_OPS.has(o.op)) {
    const minOk = () => Number.isSafeInteger(a.minOut) && a.minOut >= 0;
    if (o.op === 'launch') {
      if (typeof a.about !== 'string' || [...a.about].length > 280 || CONTROL.test(a.about.replace(/\n/g, ''))) bad('about — up to 280 characters, no invisible ones');
      if (typeof a.image !== 'string' || a.image.length > 200 || (a.image && !/^https:\/\/[a-z0-9.-]+\.[a-z]{2,}(\/[^\s]*)?$/i.test(a.image))) bad('image — an https://… link up to 200 characters, or empty');
      if (!Number.isSafeInteger(a.buy) || a.buy < 0) bad('first buy — XPC units ≥ 0');
    }
    if (o.op === 'buy' && (!isAmount(a.xpc) || !minOk())) bad('buy: xpc units ≥ 1 and minOut ≥ 0');
    if (o.op === 'sell' && (!isAmount(a.amount) || !minOk())) bad('sell: amount ≥ 1 and minOut ≥ 0');
    if (o.op === 'swap' && (!['XPC', 'token'].includes(a.give) || !isAmount(a.amount) || !minOk())) bad('swap: give XPC or token, amount ≥ 1, minOut ≥ 0');
    if (o.op === 'lpcfg' && (!Number.isSafeInteger(a.feeBps) || a.feeBps < 0 || a.feeBps > MAX_FEE_BPS || !Number.isSafeInteger(a.authorBps) || a.authorBps < 0 || a.authorBps > 10_000)) bad(`lpcfg: feeBps 0–${MAX_FEE_BPS}, authorBps 0–10000`);
    if ('id' in a && !isId(a.id)) bad('bad token id');
  } else if (o.op === 'retire') {
    if (!isId(a.id)) bad('bad token id');
  } else if (o.op === 'lpclose') {
    // service checked above
  } else if (o.op === 'relay') {
    if (typeof a.url !== 'string' || a.url.length > 200 || (a.url && !/^https:\/\/[a-z0-9.-]+\.[a-z]{2,}(:\d{1,5})?(\/[^\s]*)?$/i.test(a.url))) bad('relay url — an https://… link up to 200 characters, or empty to close');
  } else if (o.op === 'split') {
    if (!isAddress(a.to)) bad('split: to — an address');
    if (!isAmount(a.goal)) bad('split: goal — whole XPC units, from 1');
    if (a.parts !== null) {
      if (!Array.isArray(a.parts) || a.parts.length < 1 || a.parts.length > MAX_SPLIT_PARTS) bad(`split: parts — 1 to ${MAX_SPLIT_PARTS} payers, or null for anyone`);
      const seen = new Set();
      let sum = 0;
      for (const p of a.parts) {
        if (!p || typeof p !== 'object' || Array.isArray(p) || Object.keys(p).sort().join(',') !== 'amount,who' || !isAddress(p.who) || !isAmount(p.amount)) bad('split: each part is { who, amount }');
        if (seen.has(p.who)) bad('split: a payer is listed twice');
        seen.add(p.who); sum += p.amount;
      }
      if (sum !== a.goal) bad('split: goal must equal the sum of the parts');
    }
    if (!Number.isSafeInteger(a.until) || a.until <= o.time + 60_000 || a.until > o.time + MAX_SPLIT_DAYS * 86_400_000) bad(`split: until — from a minute to ${MAX_SPLIT_DAYS} days ahead`);
    if (a.memo !== null && (typeof a.memo !== 'string' || [...a.memo].length > 140 || CONTROL.test(a.memo))) bad('reference — up to 140 characters, no invisible ones');
  } else if (o.op === 'chip' || o.op === 'unsplit') {
    if (!isHash(a.id)) bad('bad payment id');
    if (o.op === 'chip' && !isAmount(a.amount)) bad('amount — whole XPC units, from 1');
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
  const v3 = (ctx.netVersion ?? 1) >= CAPS_VERSION;
  if (o.op === 'create') {
    if (!ctx.nickOf.get(who)) bad('only an account with a nick can issue a token');
    const id = tokenIdOf(o.z);
    if (st.tokens.has(id)) bad('this token already exists');
    if (st.tokens.size >= MAX_TOKENS) bad('too many tokens in the network');
    if ('service' in a) bad('a token belongs to its issuer: there is no service field');
    for (const tk of st.tokens.values()) if (!tk.service && tk.symbol === a.symbol) bad(`symbol ${a.symbol} is already taken`);
    // open protocol: a refundable deposit (back on retire) is locked together with the fee
    const deposit = v3 ? ctx.deposits?.token ?? 0 : 0;
    if (deposit > 0) {
      const fee = Math.max(0, ctx.fee ?? 0);
      lockXpc(ctx, who, deposit + fee, o.z, `issuing a token locks a deposit of ${deposit / 1000} XPC${fee ? ` and costs ${fee / 1000} XPC` : ''} — not enough free XPC`);
      if (fee) ctx.payouts.push({ kind: 'token-fee', id, to: ctx.feeAddress, amount: fee });
    } else if (ctx.fee > 0) {
      // fee: burn fee of the issuer's free XPC, mint the same amount to the network wallet
      const free = ctx.L.unspent(who).filter((u) => !u.lock && !ctx.maturing(u.parent));
      if (free.reduce((s, u) => s + count(u.ranges), 0) < ctx.fee) bad(`issuing a token costs ${ctx.fee / 1000} XPC — not enough free XPC`);
      let left = ctx.fee;
      for (const u of free) { if (left <= 0) break; const part = lowest(u.ranges, left); ctx.L.burn(u.parent, part, o.z); left -= count(part); }
      ctx.payouts.push({ kind: 'token-fee', id, to: ctx.feeAddress, amount: ctx.fee });
    }
    st.tokens.set(id, { id, symbol: a.symbol, name: a.name.trim(), decimals: a.decimals, issuer: who, supply: a.supply, max: a.max, mintable: a.mintable, created: t, ...(deposit > 0 ? { deposit } : {}) });
    if (a.supply > 0) add(id, who, a.supply);
    return { op: 'create', id };
  }
  if (SWAP_OPS.has(o.op)) return applySwap(o, who, t, st, ctx, add, take);
  if (LAUNCH_OPS.has(o.op)) return applyLaunch(o, who, t, st, ctx, add, take);
  if (OPEN_OPS.has(o.op)) {
    if (!v3) bad(`this action switches on with protocol version ${CAPS_VERSION}`);
    return applyOpen(o, who, t, st, ctx, take);
  }
  const tk = st.tokens.get(a.id) ?? bad('no such token');
  const controls = () => who === tk.issuer;
  if (o.op === 'mint') {
    if (!controls()) bad('only the issuer can mint more');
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
  if (!controls()) bad('only the issuer can turn minting off');
  if (!tk.mintable) bad('minting is already turned off');
  st.tokens.set(tk.id, { ...tk, mintable: false });
  return { op: 'freeze', id: tk.id };
}

// Burn n free XPC units of `who` on the ledger copy (they come back through ctx.payouts).
function lockXpc(ctx, who, n, z, why = 'not enough free XPC') {
  const free = ctx.L.unspent(who).filter((u) => !u.lock && !ctx.maturing(u.parent));
  if (free.reduce((q, u) => q + count(u.ranges), 0) < n) bad(why);
  let left = n;
  for (const u of free) { if (left <= 0) break; const part = lowest(u.ranges, left); ctx.L.burn(u.parent, part, z); left -= count(part); }
}

// ───────────── launchpad and pools (src/launch.mjs) ─────────────
function applyLaunch(o, who, t, st, ctx, add, take) {
  if (!((ctx.netVersion ?? 1) >= CAPS_VERSION)) bad(`the launchpad switches on with protocol version ${CAPS_VERSION}`);
  const a = o.a;
  if (o.op === 'lpcfg') {
    if (!ctx.nickOf.get(who)) bad('only an account with a nick opens a launchpad');
    if (a.service !== padIdOf(who)) bad(`your launchpad id is ${padIdOf(who)}`);
    const m = st.lpcfg ?? (st.lpcfg = new Map());
    const cur = m.get(a.service);
    let deposit = cur?.deposit ?? 0;
    if (!cur) { deposit = ctx.deposits?.pad ?? 0; if (deposit > 0) lockXpc(ctx, who, deposit, o.z, `opening a launchpad locks a deposit of ${deposit / 1000} XPC — not enough free XPC`); }
    m.set(a.service, { owner: who, feeBps: a.feeBps, authorBps: a.authorBps, at: t, deposit });
    return { op: 'lpcfg', id: a.service };
  }
  const curves = st.curves ?? (st.curves = new Map());
  // fees go to whoever heads the service now and to the token's author; a service that is not active takes nothing
  const cfgFor = (pad) => st.lpcfg?.get(pad) ?? { feeBps: 0, authorBps: 0 }; // a closed pad takes nothing
  const payFees = (c, q) => {
    if (q.author > 0) ctx.payouts.push({ kind: 'launch-author', id: c.id, to: c.author, amount: q.author });
    if (q.fee - q.author > 0) ctx.payouts.push({ kind: 'launch-fee', id: c.id, to: st.lpcfg.get(c.service).owner, amount: q.fee - q.author });
  };
  const buyOnCurve = (c, spend, minOut) => {
    const q = quoteBuy(c, spend, cfgFor(c.service)) ?? bad('nothing to buy for this amount');
    if (q.out < minOut) bad(`the price moved: you would get ${q.out}, less than ${minOut}`);
    c.vx += q.cost; c.vt -= q.out; c.x += q.cost; c.left -= q.out;
    add(c.id, who, q.out);
    payFees(c, q);
    if (q.graduate) { c.status = 'pool'; c.graduated = t; c.pool = { x: c.x, t: Number(POOL_TOKENS) }; c.x = 0; }
    return q;
  };
  if (o.op === 'launch') {
    if (!ctx.nickOf.get(who)) bad('only an account with a nick launches a token');
    if (!st.lpcfg?.has(a.service)) bad('no such launchpad (anyone with a nick can open one)');
    const id = tokenIdOf(o.z);
    if (st.tokens.has(id)) bad('this token already exists');
    if (st.tokens.size >= MAX_TOKENS || curves.size >= MAX_CURVES) bad('too many tokens in the network');
    for (const tk of st.tokens.values()) if (tk.service === a.service && tk.symbol === a.symbol) bad(`symbol ${a.symbol} is already taken on this launchpad`);
    const c = newCurve({ id, service: a.service, author: who, t });
    let q = null;
    if (a.buy > 0) {
      q = quoteBuy(c, a.buy, cfgFor(a.service)) ?? bad('the first buy is too small');
      if (q.graduate) bad('the first buy cannot take the whole curve');
    }
    const lock = (ctx.fee ?? 0) + (q ? q.cost + q.fee : 0);
    if (lock > 0) lockXpc(ctx, who, lock, o.z);
    if (ctx.fee > 0) ctx.payouts.push({ kind: 'token-fee', id, to: ctx.feeAddress, amount: ctx.fee });
    st.tokens.set(id, { id, symbol: a.symbol, name: a.name.trim(), decimals: DECIMALS, issuer: who, supply: Number(SUPPLY), max: Number(SUPPLY), mintable: false, created: t, service: a.service, via: 'launch', about: a.about.trim(), image: a.image });
    curves.set(id, c);
    if (a.buy > 0) buyOnCurve(c, a.buy, 0);
    return { op: 'launch', id };
  }
  const old = curves.get(a.id) ?? bad('this token is not on the launchpad');
  const c = { ...old, ...(old.pool ? { pool: { ...old.pool } } : {}) };
  if (o.op === 'buy') {
    if (c.status !== 'curve') bad('this token has moved to its pool: swap there');
    const q0 = quoteBuy(c, a.xpc, cfgFor(c.service)) ?? bad('nothing to buy for this amount');
    lockXpc(ctx, who, q0.cost + q0.fee, o.z);
    buyOnCurve(c, a.xpc, a.minOut);
  } else if (o.op === 'sell') {
    if (c.status !== 'curve') bad('this token has moved to its pool: swap there');
    if (balanceOf(st, c.id, who) < a.amount) bad('not enough tokens');
    const q = quoteSell(c, a.amount, cfgFor(c.service)) ?? bad('this sells for nothing');
    if (q.out < a.minOut) bad(`the price moved: you would get ${q.out}, less than ${a.minOut}`);
    take(c.id, who, a.amount);
    c.vx -= q.gross; c.vt += a.amount; c.x -= q.gross; c.left += a.amount;
    if (q.out > 0) ctx.payouts.push({ kind: 'launch-sell', id: c.id, to: who, amount: q.out });
    payFees(c, q);
  } else {
    if (c.status !== 'pool') bad('the pool opens when the curve is sold out');
    const q = quoteSwap(c.pool, a.give, a.amount, cfgFor(c.service)) ?? bad('this amount swaps for nothing');
    if (q.out < a.minOut) bad(`the price moved: you would get ${q.out}, less than ${a.minOut}`);
    if (a.give === 'XPC') {
      lockXpc(ctx, who, a.amount, o.z);
      c.pool.x += q.inPool; c.pool.t -= q.outPool;
      add(c.id, who, q.out);
    } else {
      take(c.id, who, a.amount);
      c.pool.t += q.inPool; c.pool.x -= q.outPool;
      ctx.payouts.push({ kind: 'launch-swap', id: c.id, to: who, amount: q.out });
    }
    payFees(c, q);
  }
  curves.set(c.id, c);
  return { op: o.op, id: c.id };
}

// ───────────── open protocol: deposits, relays, shared payments ─────────────
function applyOpen(o, who, t, st, ctx, take) {
  const a = o.a;
  const refund = (kind, id, to, n) => { if (n > 0) ctx.payouts.push({ kind, id, to, amount: n }); };
  if (o.op === 'retire') {
    const tk = st.tokens.get(a.id) ?? bad('no such token');
    if (who !== tk.issuer) bad('only the issuer retires a token');
    if (st.curves?.has(tk.id)) bad('a launchpad token cannot be retired');
    if (balanceOf(st, tk.id, who) !== tk.supply) bad('retire only when you hold the whole supply (others still have some)');
    if (tk.supply > 0) take(tk.id, who, tk.supply);
    st.tokens.delete(tk.id);
    refund('deposit', tk.id, who, tk.deposit ?? 0);
    return { op: 'retire', id: tk.id };
  }
  if (o.op === 'lpclose') {
    const pad = st.lpcfg?.get(a.service) ?? bad('no such launchpad');
    if (pad.owner !== who) bad('only the owner closes a launchpad');
    st.lpcfg.delete(a.service);
    refund('deposit', a.service, who, pad.deposit ?? 0);
    return { op: 'lpclose', id: a.service };
  }
  if (o.op === 'relay') {
    if (!ctx.nickOf.get(who)) bad('only an account with a nick runs a relay');
    const id = padIdOf(who);
    const m = st.relays ?? (st.relays = new Map());
    const cur = m.get(id);
    if (!a.url) {
      if (!cur) bad('you have no relay to close');
      m.delete(id);
      refund('deposit', id, who, cur.deposit ?? 0);
      return { op: 'relay', id };
    }
    let deposit = cur?.deposit ?? 0;
    if (!cur) { deposit = ctx.deposits?.relay ?? 0; if (deposit > 0) lockXpc(ctx, who, deposit, o.z, `a relay locks a deposit of ${deposit / 1000} XPC — not enough free XPC`); }
    m.set(id, { id, owner: who, url: a.url, at: t, deposit });
    return { op: 'relay', id };
  }
  const splits = st.splits ?? (st.splits = new Map());
  if (o.op === 'split') {
    if (splits.has(o.z)) bad('this payment already exists');
    const open = [...splits.values()].filter((x) => x.status === 'open');
    if (open.length >= MAX_OPEN_SPLITS) bad('too many open shared payments on the network: try later');
    if (open.filter((x) => x.creator === who).length >= MAX_SPLITS_PER_CREATOR) bad(`you already have ${MAX_SPLITS_PER_CREATOR} open shared payments`);
    splits.set(o.z, { id: o.z, creator: who, to: a.to, goal: a.goal, parts: a.parts, until: a.until, memo: a.memo, paid: [], total: 0, status: 'open', opened: t, closed: null });
    return { op: 'split', id: o.z };
  }
  const x = splits.get(a.id) ?? bad('no such shared payment');
  if (x.status !== 'open') bad(`the payment is already ${x.status}`);
  if (o.op === 'unsplit') {
    if (who !== x.creator) bad('only the creator cancels a shared payment');
    if (x.refunded) bad('the time is over and the money is already going back');
    if (x.paid.length > MAX_UNSPLIT_PAYERS) bad(`more than ${MAX_UNSPLIT_PAYERS} people have paid: the money goes back by itself when the time runs out`);
    for (const [p, n] of x.paid) refund('split-refund', x.id, p, n);
    splits.set(x.id, { ...x, status: 'cancelled', closed: t });
    return { op: 'unsplit', id: x.id };
  }
  if (t >= x.until) bad('the time for this payment is over');
  if (x.parts) {
    const part = x.parts.find((p) => p.who === who) ?? bad('you are not among the payers of this payment');
    if (x.paid.some(([p]) => p === who)) bad('you have already paid your part');
    if (a.amount !== part.amount) bad(`your part is exactly ${part.amount} units`);
  } else if (a.amount > x.goal - x.total) bad(`only ${x.goal - x.total} units are still missing`);
  lockXpc(ctx, who, a.amount, o.z);
  const paid = x.paid.map((e) => [...e]);
  const mine = paid.find(([p]) => p === who);
  if (mine) mine[1] += a.amount; else paid.push([who, a.amount]);
  const total = x.total + a.amount;
  if (total === x.goal) {
    ctx.payouts.push({ kind: 'split', id: x.id, to: x.to, amount: total });
    splits.set(x.id, { ...x, paid, total, status: 'done', closed: t });
  } else splits.set(x.id, { ...x, paid, total });
  return { op: 'chip', id: x.id };
}

// At every seal (open protocol): shared payments whose time ran out return every payment, in creation order.
// room — how many payouts this seal may still carry (audit C-3). A payment with more payers than that is returned in
// parts: `refunded` counts the payers already paid back, and it stays open until everyone is.
export function expireSplits(st, t, payouts, room = Infinity) {
  if (!st.splits) return;
  for (const x of st.splits.values()) {
    if (x.status !== 'open' || x.until > t) continue;
    const { refunded = 0, ...rest } = x;
    if (x.paid.length > refunded && room <= 0) return;
    const part = x.paid.slice(refunded, refunded + room);
    for (const [p, n] of part) payouts.push({ kind: 'split-refund', id: x.id, to: p, amount: n });
    room -= part.length;
    const done = refunded + part.length;
    st.splits.set(x.id, done >= x.paid.length ? { ...rest, status: 'expired', closed: t } : { ...rest, refunded: done });
  }
}

// From protocol 5: an offer whose time ran out gives back what it locked by itself, in the order the offers were made
// (before, it stayed open until its maker cancelled it and kept taking a place). At most `room` offers per seal.
export const OFFER_EXPIRY_VERSION = 5;
export function expireOffers(st, t, payouts, room = Infinity) {
  if (!st.offers) return;
  for (const x of st.offers.values()) {
    if (x.status !== 'open' || x.until > t) continue;
    if (room-- <= 0) return;
    if (x.give === 'XPC') payouts.push({ kind: 'offer-expired', id: x.id, to: x.maker, amount: x.giveAmount });
    else st.balances.set(`${x.give}|${x.maker}`, (st.balances.get(`${x.give}|${x.maker}`) ?? 0) + x.giveAmount);
    st.offers.set(x.id, { ...x, status: 'expired', closed: t });
  }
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
