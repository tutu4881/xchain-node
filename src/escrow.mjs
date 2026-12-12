// xchain · deal with a guarantor (escrow)
//
// The buyer pays the seller, but the money does not go at once: the network holds it until
//   • the buyer says «received» (release) — then the XPC go to the seller;
//   • or the seller gives it back (refund) — the XPC go back to the buyer;
//   • or the arbiter (if one was named at opening) settles the dispute: release or refund;
//   • or the deadline until passes — after it the buyer can take the money back (refund).
// Nobody but these people moves the money; neither the network owner nor IMPERATOR can.
//
// Stages (for shops): paid → shipped (ship, seller) → received (release, buyer).
// If quiet was set at opening and the buyer stays silent for quiet ms after shipping, the seller takes the money (claim).
// The buyer can open a dispute: then there is no automatic payout, the arbiter decides (or the parties themselves).
//
// An action is a separate signed object (like ranks and votes), with work:
//   { v: 1, kind: 'escrow', net, from, op, a, time, z, u, i }
//   open    a: { to, arbiter, amount, until, memo, quiet } — from = buyer; quiet: null or 1 h…90 days
//   ship    a: { id, note }   — from = seller: «shipped» (note — e.g. a tracking number)
//   dispute a: { id, note }   — from = buyer: dispute; there will be no automatic payout any more
//   claim   a: { id }         — from = seller: after ship + quiet, if there is no dispute
//   release a: { id }         — from = buyer or arbiter
//   refund  a: { id }         — from = seller, arbiter, or the buyer after until (if not shipped yet)
// deal id = z of the open action.
//
// Protocol 4 adds two more things on the same «burn now, mint on payout» rails:
//
// Hash lock (HTLC) — a payment that the recipient takes by showing a secret; with the same SHA-256 hash on
// another chain it makes an atomic swap (BTC, ETH, any chain with hash-time-locked contracts):
//   lock    a: { to, amount, hash, until, memo } — from = payer; hash = SHA-256(secret), 64 hex; until — up to 30 days
//   unlock  a: { id, secret }  — anyone with the secret (1–128 bytes, hex), before until: the XPC go to `to`, the secret
//                               becomes public (so the other side of the swap can use it)
//   When a seal's time passes until, the lock expires and the XPC go back to the payer automatically.
//
// Vault — a shared account that pays out only with M of N member signatures (multisig):
//   vault   a: { members, threshold, name } — 2–10 sorted addresses including the creator; vault id = z
//   deposit a: { id, amount }               — anyone puts free XPC into the vault
//   spend   a: { id, to, amount, memo }     — a member proposes a payment (counts as their approval); id of the spend = z
//   approve a: { id }                       — another member approves a spend; at `threshold` approvals it is paid
//   revoke  a: { id }                       — the proposer withdraws a spend that is not paid yet
//   A spend not paid within 30 days expires.
//
// Subscription — the payer allows `to` to take `amount` once per `period` (pull payments, like a card subscription):
//   sub     a: { to, amount, period, count, memo } — from = payer; period 1 min … 366 days; count 1–1000 or null (until cancelled)
//   collect a: { id }   — from = `to`, once each period: the seal takes `amount` from the payer's free XPC
//                         (missed periods are not collected later); refused if the payer lacks free XPC then
//   unsub   a: { id }   — payer or recipient ends it
//
// Scheduled payment — XPC leave now, arrive at a set time; the payer can call them back before that:
//   later   a: { to, amount, at, memo } — from = payer; at 1 min … 366 days ahead; paid automatically by the first seal past `at`
//   recall  a: { id }                   — the payer takes it back before `at`
//
// How it goes into a seal (deterministic, the same in all nodes), just like recovery by guardians:
//   open    — the seal burns amount of the buyer's free tokens (not staked, not the ones being unlocked);
//   release / refund — the seal mints the same number of new numbers to the recipient (lines at the end of mint.outs,
//             their count goes into mint.rec together with recoveries). The amount of XPC in the network does not change:
//             while the deal is open, these XPC are «in escrow» (counted separately).

import { createHash } from 'node:crypto';
import { hash, canon, isHash, isPub, isAddress, verifySig, addressOf } from './crypto.mjs';
import { XError, hasWork, doWork } from './x.mjs';
import { subtract, count, normalize } from './ranges.mjs';

const bad = (m) => { throw new XError(m); };

export const ESCROW_TTL = 10 * 60_000;            // an action that waited over 10 min is not taken
export const MAX_ESCROW_DAYS = 365;
export const MAX_OPEN_ESCROWS = 10_000;           // so deals cannot flood memory
// From protocol 5 (audit M-4): a deal, a hash lock or a scheduled payment holds at least MIN_HELD, and there is room for
// ten times more of them. Before, 10,000 of them with 0.001 XPC each (10 XPC in all) took every place for up to a year.
export const HELD_VERSION = 5, MIN_HELD = 1000, MAX_OPEN_HELD = 100_000;
const roomFor = (open, a, ctx, why) => {
  const v5 = (ctx.netVersion ?? 1) >= HELD_VERSION;
  if (v5 && a.amount < MIN_HELD) bad('at least 1 XPC');
  if (open.length >= (v5 ? MAX_OPEN_HELD : MAX_OPEN_ESCROWS)) bad(why);
};
export const MAX_PER_PAYER = 100;                 // open deals per buyer
export const LOCK_VERSION = 4;                    // hash locks and vaults count from this protocol version
export const MAX_LOCK_DAYS = 30, MAX_SPEND_DAYS = 30;
export const MAX_MEMBERS = 10, MAX_VAULTS = 10_000, MAX_VAULTS_PER_CREATOR = 20, MAX_OPEN_SPENDS = 50;
const NEW_OPS = new Set(['lock', 'unlock', 'vault', 'deposit', 'spend', 'approve', 'revoke', 'sub', 'collect', 'unsub', 'later', 'recall']);
export const MIN_PERIOD = 60_000, MAX_PERIOD = 366 * 86_400_000, MAX_COUNT = 1000, MAX_LATER_DAYS = 366, MAX_SUBS_PER_PAYER = 100;
const OPS = ['open', 'ship', 'dispute', 'claim', 'release', 'refund', ...NEW_OPS];
const ARGS = { open: ['amount', 'arbiter', 'memo', 'quiet', 'to', 'until'], ship: ['id', 'note'], dispute: ['id', 'note'], claim: ['id'], release: ['id'], refund: ['id'],
  lock: ['amount', 'hash', 'memo', 'to', 'until'], unlock: ['id', 'secret'], vault: ['members', 'name', 'threshold'], deposit: ['amount', 'id'],
  spend: ['amount', 'id', 'memo', 'to'], approve: ['id'], revoke: ['id'],
  sub: ['amount', 'count', 'memo', 'period', 'to'], collect: ['id'], unsub: ['id'], later: ['amount', 'at', 'memo', 'to'], recall: ['id'] };
export const sha256hex = (hexBytes) => createHash('sha256').update(Buffer.from(hexBytes, 'hex')).digest('hex');
// XPC an action takes from the sender's free balance (burned in the seal)
export const burnOf = (o) => (isEscrow(o) && ['open', 'lock', 'deposit', 'later'].includes(o.op) && Number.isSafeInteger(o.a?.amount) ? o.a.amount : 0);
// Whose free XPC an action burns and how many: { who, amount } or null. collect burns the PAYER's XPC (they signed the subscription).
export function burnerOf(o, escrows) {
  if (!isEscrow(o)) return null;
  if (burnOf(o)) return { who: addressOf(o.from), amount: o.a.amount };
  if (o.op === 'collect') { const e = escrows.get(o.a?.id); return e?.type === 'sub' ? { who: e.payer, amount: e.amount } : null; }
  return null;
}
export const MIN_QUIET = 3600_000, MAX_QUIET = 90 * 86_400_000;
const KEYS = ['v', 'kind', 'net', 'from', 'op', 'a', 'time', 'z', 'u', 'i'].sort().join(',');
const CONTROL = /[\u0000-\u001f\u007f-\u009f​-‏‪-‮⁦-⁩]/;
const bodyOf = (o) => ({ v: o.v, kind: o.kind, net: o.net, from: o.from, op: o.op, a: o.a, time: o.time });

export const isEscrow = (o) => Boolean(o && typeof o === 'object' && o.kind === 'escrow');
export const emptyEscrows = () => new Map();

export function makeEscrowOp(kp, { net, op, a, time = Date.now() }, work) {
  const body = { v: 1, kind: 'escrow', net, from: kp.pub, op, a, time };
  const z = hash(canon(body));
  return { ...body, z, u: kp.sign(z), i: doWork(z, work) };
}

export function checkEscrowOp(o, work) {
  if (!isEscrow(o) || Array.isArray(o) || Object.keys(o).sort().join(',') !== KEYS) bad('deal action is damaged');
  if (o.v !== 1 || !isHash(o.net) || !isPub(o.from) || !Number.isSafeInteger(o.time) || o.time < 0) bad('deal action is damaged');
  if (!OPS.includes(o.op)) bad('unknown deal action');
  const a = o.a;
  if (!a || typeof a !== 'object' || Array.isArray(a) || Object.keys(a).sort().join(',') !== ARGS[o.op].join(',')) bad(`action ${o.op}: fields ${ARGS[o.op].join(', ')}`);
  if (o.op === 'open') {
    if (!isAddress(a.to)) bad('bad seller address');
    if (a.to === addressOf(o.from)) bad('a deal with yourself makes no sense');
    if (a.arbiter !== null && (!isAddress(a.arbiter) || a.arbiter === a.to || a.arbiter === addressOf(o.from))) bad('arbiter — a third address (neither buyer nor seller) or null');
    if (!Number.isSafeInteger(a.amount) || a.amount < 1) bad('amount — an integer number of XPC units, from 1');
    if (!Number.isSafeInteger(a.until) || a.until <= o.time || a.until > o.time + MAX_ESCROW_DAYS * 86_400_000) bad(`deadline — from now up to ${MAX_ESCROW_DAYS} days`);
    if (typeof a.memo !== 'string' || [...a.memo].length > 140 || CONTROL.test(a.memo)) bad('description — up to 140 characters, no invisible ones');
    if (a.quiet !== null && (!Number.isSafeInteger(a.quiet) || a.quiet < MIN_QUIET || a.quiet > MAX_QUIET)) bad('silence after shipping — from 1 hour to 90 days, or null');
  } else if (o.op === 'lock') {
    if (!isAddress(a.to) || a.to === addressOf(o.from)) bad('to — another address');
    if (!Number.isSafeInteger(a.amount) || a.amount < 1) bad('amount — an integer number of XPC units, from 1');
    if (typeof a.hash !== 'string' || !/^[0-9a-f]{64}$/.test(a.hash)) bad('hash — SHA-256 of the secret, 64 hex characters');
    if (!Number.isSafeInteger(a.until) || a.until < o.time + 60_000 || a.until > o.time + MAX_LOCK_DAYS * 86_400_000) bad(`until — from 1 minute up to ${MAX_LOCK_DAYS} days ahead`);
    if (typeof a.memo !== 'string' || [...a.memo].length > 140 || CONTROL.test(a.memo)) bad('memo — up to 140 characters, no invisible ones');
  } else if (o.op === 'vault') {
    const m = a.members;
    if (!Array.isArray(m) || m.length < 2 || m.length > MAX_MEMBERS || !m.every(isAddress) || new Set(m).size !== m.length || m.some((x, i) => i && m[i - 1] >= x)) bad(`members — 2–${MAX_MEMBERS} different addresses, sorted`);
    if (!m.includes(addressOf(o.from))) bad('the creator must be one of the members');
    if (!Number.isSafeInteger(a.threshold) || a.threshold < 1 || a.threshold > m.length) bad(`threshold — from 1 to ${m.length}`);
    if (typeof a.name !== 'string' || !a.name.trim() || [...a.name].length > 40 || CONTROL.test(a.name)) bad('name — 1–40 characters, no invisible ones');
  } else if (o.op === 'sub' || o.op === 'later') {
    if (!isAddress(a.to) || a.to === addressOf(o.from)) bad('to — another address');
    if (!Number.isSafeInteger(a.amount) || a.amount < 1) bad('amount — an integer number of XPC units, from 1');
    if (typeof a.memo !== 'string' || [...a.memo].length > 140 || CONTROL.test(a.memo)) bad('memo — up to 140 characters, no invisible ones');
    if (o.op === 'sub') {
      if (!Number.isSafeInteger(a.period) || a.period < MIN_PERIOD || a.period > MAX_PERIOD) bad('period — from 1 minute to 366 days');
      if (a.count !== null && (!Number.isSafeInteger(a.count) || a.count < 1 || a.count > MAX_COUNT)) bad(`count — 1 to ${MAX_COUNT} payments, or null (until cancelled)`);
    } else if (!Number.isSafeInteger(a.at) || a.at < o.time + 60_000 || a.at > o.time + MAX_LATER_DAYS * 86_400_000) bad(`at — from 1 minute up to ${MAX_LATER_DAYS} days ahead`);
  } else {
    if (!isHash(a.id)) bad('bad id');
    if ('note' in a && (typeof a.note !== 'string' || [...a.note].length > 140 || CONTROL.test(a.note))) bad('note — up to 140 characters, no invisible ones');
    if (o.op === 'unlock' && (typeof a.secret !== 'string' || !/^([0-9a-f]{2}){1,128}$/.test(a.secret))) bad('secret — 1–128 bytes in hex');
    if ((o.op === 'deposit' || o.op === 'spend') && (!Number.isSafeInteger(a.amount) || a.amount < 1)) bad('amount — an integer number of XPC units, from 1');
    if (o.op === 'spend' && !isAddress(a.to)) bad('to — an address');
    if (o.op === 'spend' && (typeof a.memo !== 'string' || [...a.memo].length > 140 || CONTROL.test(a.memo))) bad('memo — up to 140 characters, no invisible ones');
  }
  if (hash(canon(bodyOf(o))) !== o.z) bad('action z does not match its data');
  if (!verifySig(o.from, o.z, o.u)) bad('action signature is invalid');
  if (!hasWork(o.z, o.i, work)) bad('no work');
  return addressOf(o.from);
}

export const copyEscrows = (m) => new Map(m);

// Free tokens of an address on lattice L (not staked and not still being unlocked): [{ parent, ranges }] in lattice order.
function freeOf(L, address, maturing) {
  return L.unspent(address).filter((u) => !u.lock && !maturing(u.parent));
}

// The smallest k numbers from a set of ranges (deterministic).
function lowest(ranges, k) {
  const out = [];
  for (const [a, b] of normalize(ranges)) {
    if (k <= 0) break;
    const take = Math.min(k, b - a + 1);
    out.push([a, a + take - 1]);
    k -= take;
  }
  return out;
}

// Apply an action to the deal state (on a copy). ctx: { L, maturing(parentId), work, payouts[] }.
//   open — burns the buyer's tokens on L (L.burn); release/refund — adds a payout to ctx.payouts.
export function applyEscrow(o, t, escrows, ctx) {
  const who = checkEscrowOp(o, ctx.work);
  if (o.time > t + 10_000) bad('action from the future');
  if (o.time < t - ESCROW_TTL) bad('action is stale (over 10 min) — sign it again');
  const a = o.a;
  if (NEW_OPS.has(o.op)) {
    if (!(ctx.netVersion >= LOCK_VERSION)) bad(`hash locks and vaults work from protocol ${LOCK_VERSION} (the network votes for it)`);
    return applyNew(o, who, t, escrows, ctx);
  }
  if (o.op === 'open') {
    if (escrows.has(o.z)) bad('this deal already exists');
    const open = [...escrows.values()].filter((e) => e.status === 'open' && !e.type);
    roomFor(open, a, ctx, 'too many open deals in the network — try later');
    if (open.filter((e) => e.payer === who).length >= MAX_PER_PAYER) bad(`you already have ${MAX_PER_PAYER} open deals`);
    const free = freeOf(ctx.L, who, ctx.maturing);
    if (free.reduce((s, u) => s + count(u.ranges), 0) < a.amount) bad('not enough free XPC for the deal');
    burnFree(ctx, free, a.amount, o.z);
    escrows.set(o.z, { id: o.z, payer: who, to: a.to, arbiter: a.arbiter, amount: a.amount, until: a.until, memo: a.memo, quiet: a.quiet, stage: 'paid', shipped: null, shipNote: '', disputed: null, disputeNote: '', status: 'open', opened: t, closed: null, by: null });
    return { op: 'open', id: o.z };
  }
  const e = escrows.get(a.id);
  if (!e || e.type) bad('no such deal');
  if (e.status !== 'open') bad(`the deal is already closed (${e.status === 'released' ? 'the seller got the money' : 'the money was returned'})`);
  if (o.op === 'ship') {
    if (who !== e.to) bad('only the seller can mark «shipped»');
    if (e.stage === 'shipped') bad('already marked «shipped»');
    escrows.set(e.id, { ...e, stage: 'shipped', shipped: t, shipNote: a.note });
    return { op: 'ship', id: e.id };
  }
  if (o.op === 'dispute') {
    if (who !== e.payer) bad('the buyer opens a dispute');
    if (e.disputed) bad('a dispute is already open');
    escrows.set(e.id, { ...e, disputed: t, disputeNote: a.note });
    return { op: 'dispute', id: e.id };
  }
  if (o.op === 'claim') {
    if (who !== e.to) bad('only the seller can take the money after the silence');
    if (e.stage !== 'shipped') bad('mark «shipped» first');
    if (e.quiet === null) bad('this deal has no automatic payout — the buyer or the arbiter releases the money');
    if (e.disputed) bad('the buyer opened a dispute — the arbiter decides');
    if (t < e.shipped + e.quiet) bad(`the buyer still has time (until ${new Date(e.shipped + e.quiet).toISOString().slice(0, 16).replace('T', ' ')} UTC)`);
    escrows.set(e.id, { ...e, status: 'released', closed: t, by: who });
    ctx.payouts.push({ id: e.id, to: e.to, amount: e.amount });
    return { op: 'claim', id: e.id };
  }
  if (o.op === 'release') {
    if (who !== e.payer && who !== e.arbiter) bad('only the buyer or the arbiter can release the money to the seller');
    escrows.set(e.id, { ...e, status: 'released', closed: t, by: who });
    ctx.payouts.push({ id: e.id, to: e.to, amount: e.amount });
    return { op: 'release', id: e.id };
  }
  const late = t >= e.until;
  if (who === e.payer && late && e.stage === 'shipped') bad('the goods are already shipped — open a dispute, the arbiter decides (or the seller refunds)');
  if (who !== e.to && who !== e.arbiter && !(who === e.payer && late)) bad(late ? 'the seller, the arbiter or the buyer can refund' : 'before the deadline only the seller or the arbiter can refund');
  escrows.set(e.id, { ...e, status: 'refunded', closed: t, by: who });
  ctx.payouts.push({ id: e.id, to: e.payer, amount: e.amount });
  return { op: 'refund', id: e.id };
}

function burnFree(ctx, free, amount, by) {
  let left = amount;
  for (const u of free) {
    if (left <= 0) break;
    const take = lowest(u.ranges, left);
    ctx.L.burn(u.parent, take, by);
    left -= count(take);
  }
}

function takeFree(ctx, who, amount, by, what) {
  const free = freeOf(ctx.L, who, ctx.maturing);
  if (free.reduce((s, u) => s + count(u.ranges), 0) < amount) bad(`not enough free XPC for ${what}`);
  burnFree(ctx, free, amount, by);
}

// Protocol 4: hash locks and vaults (see the top of the file).
function applyNew(o, who, t, escrows, ctx) {
  const a = o.a;
  const all = [...escrows.values()];
  if (o.op === 'lock') {
    if (escrows.has(o.z)) bad('this lock already exists');
    const open = all.filter((e) => e.status === 'open' && e.type !== 'vault' && e.type !== 'vspend' && e.type !== 'sub');
    roomFor(open, a, ctx, 'too many open locks and deals in the network — try later');
    if (open.filter((e) => e.payer === who).length >= MAX_PER_PAYER) bad(`you already have ${MAX_PER_PAYER} open deals and locks`);
    takeFree(ctx, who, a.amount, o.z, 'the lock');
    escrows.set(o.z, { id: o.z, type: 'htlc', payer: who, to: a.to, amount: a.amount, hash: a.hash, until: a.until, memo: a.memo, secret: null, status: 'open', opened: t, closed: null, by: null });
    return { op: 'lock', id: o.z };
  }
  if (o.op === 'vault') {
    if (escrows.has(o.z)) bad('this vault already exists');
    const vaults = all.filter((e) => e.type === 'vault');
    if (vaults.length >= MAX_VAULTS) bad('too many vaults in the network');
    if (vaults.filter((e) => e.creator === who).length >= MAX_VAULTS_PER_CREATOR) bad(`you already created ${MAX_VAULTS_PER_CREATOR} vaults`);
    escrows.set(o.z, { id: o.z, type: 'vault', creator: who, members: a.members, threshold: a.threshold, name: a.name, balance: 0, status: 'open', opened: t, paid: 0 });
    return { op: 'vault', id: o.z };
  }
  if (o.op === 'sub') {
    if (escrows.has(o.z)) bad('this subscription already exists');
    if (all.filter((e) => e.type === 'sub' && e.status === 'open' && e.payer === who).length >= MAX_SUBS_PER_PAYER) bad(`you already have ${MAX_SUBS_PER_PAYER} active subscriptions`);
    escrows.set(o.z, { id: o.z, type: 'sub', payer: who, to: a.to, amount: a.amount, period: a.period, count: a.count, memo: a.memo, paid: 0, total: 0, next: t, status: 'open', opened: t, closed: null, by: null });
    return { op: 'sub', id: o.z };
  }
  if (o.op === 'later') {
    if (escrows.has(o.z)) bad('this payment already exists');
    const open = all.filter((e) => e.status === 'open' && (e.type === 'later' || e.type === 'htlc' || !e.type));
    roomFor(open, a, ctx, 'too many open payments in the network — try later');
    if (open.filter((e) => e.payer === who).length >= MAX_PER_PAYER) bad(`you already have ${MAX_PER_PAYER} open deals, locks and scheduled payments`);
    takeFree(ctx, who, a.amount, o.z, 'the payment');
    escrows.set(o.z, { id: o.z, type: 'later', payer: who, to: a.to, amount: a.amount, at: a.at, memo: a.memo, status: 'open', opened: t, closed: null, by: null });
    return { op: 'later', id: o.z };
  }
  const e = escrows.get(a.id);
  if (o.op === 'collect' || o.op === 'unsub') {
    if (!e || e.type !== 'sub') bad('no such subscription');
    if (e.status !== 'open') bad(`the subscription is ${e.status}`);
    if (o.op === 'unsub') {
      if (who !== e.payer && who !== e.to) bad('the payer or the recipient ends a subscription');
      escrows.set(e.id, { ...e, status: 'cancelled', closed: t, by: who });
      return { op: 'unsub', id: e.id };
    }
    if (who !== e.to) bad('only the recipient collects');
    if (t < e.next) bad(`not yet: the next payment is due ${new Date(e.next).toISOString().slice(0, 16).replace('T', ' ')} UTC`);
    takeFree(ctx, e.payer, e.amount, o.z, 'this period (the payer has not enough free XPC)');
    const paid = e.paid + 1;
    const next = e.next + (Math.floor((t - e.next) / e.period) + 1) * e.period; // missed periods are skipped, not collected
    const done = e.count !== null && paid >= e.count;
    escrows.set(e.id, { ...e, paid, total: e.total + e.amount, next, status: done ? 'done' : 'open', closed: done ? t : null });
    ctx.payouts.push({ kind: 'sub', id: e.id, to: e.to, amount: e.amount });
    return { op: 'collect', id: e.id };
  }
  if (o.op === 'recall') {
    if (!e || e.type !== 'later') bad('no such scheduled payment');
    if (who !== e.payer) bad('only the payer calls a payment back');
    if (e.status !== 'open') bad(`the payment is already ${e.status}`);
    if (t >= e.at) bad('too late: the payment time has come');
    escrows.set(e.id, { ...e, status: 'recalled', closed: t, by: who });
    ctx.payouts.push({ kind: 'later-recall', id: e.id, to: e.payer, amount: e.amount });
    return { op: 'recall', id: e.id };
  }
  if (o.op === 'unlock') {
    if (!e || e.type !== 'htlc') bad('no such lock');
    if (e.status !== 'open') bad(e.status === 'released' ? 'already unlocked' : 'the lock expired, the XPC went back to the payer');
    if (t >= e.until) bad('the lock expired');
    if (sha256hex(a.secret) !== e.hash) bad('the secret does not match the hash');
    escrows.set(e.id, { ...e, status: 'released', secret: a.secret, closed: t, by: who });
    ctx.payouts.push({ kind: 'htlc', id: e.id, to: e.to, amount: e.amount });
    return { op: 'unlock', id: e.id };
  }
  if (o.op === 'deposit') {
    if (!e || e.type !== 'vault') bad('no such vault');
    takeFree(ctx, who, a.amount, o.z, 'the deposit');
    escrows.set(e.id, { ...e, balance: e.balance + a.amount });
    return { op: 'deposit', id: e.id };
  }
  if (o.op === 'spend') {
    if (!e || e.type !== 'vault') bad('no such vault');
    if (!e.members.includes(who)) bad('only a member of the vault proposes a payment');
    if (escrows.has(o.z)) bad('this payment already exists');
    if (all.filter((x) => x.type === 'vspend' && x.vault === e.id && x.status === 'open' && t < x.until).length >= MAX_OPEN_SPENDS) bad(`the vault already has ${MAX_OPEN_SPENDS} open payments`);
    const sp = { id: o.z, type: 'vspend', vault: e.id, to: a.to, amount: a.amount, memo: a.memo, by: who, approvals: [who], status: 'open', opened: t, until: t + MAX_SPEND_DAYS * 86_400_000, closed: null };
    escrows.set(o.z, sp);
    if (e.threshold <= 1) pay(sp, e, t, escrows, ctx);
    return { op: 'spend', id: o.z };
  }
  if (!e || e.type !== 'vspend') bad('no such vault payment');
  const v = escrows.get(e.vault);
  if (e.status !== 'open') bad(`the payment is already ${e.status}`);
  if (t >= e.until) bad('the payment expired (30 days) — propose it again');
  if (o.op === 'revoke') {
    if (who !== e.by) bad('only who proposed the payment withdraws it');
    escrows.set(e.id, { ...e, status: 'revoked', closed: t });
    return { op: 'revoke', id: e.id };
  }
  // approve
  if (!v.members.includes(who)) bad('only a member of the vault approves');
  if (e.approvals.includes(who)) bad('you already approved this payment');
  const sp = { ...e, approvals: [...e.approvals, who].sort() };
  escrows.set(e.id, sp);
  if (sp.approvals.length >= v.threshold) pay(sp, v, t, escrows, ctx);
  return { op: 'approve', id: e.id };
}

function pay(sp, v, t, escrows, ctx) {
  if (v.balance < sp.amount) bad(`the vault has ${v.balance} units, the payment needs ${sp.amount} — deposit first`);
  escrows.set(v.id, { ...v, balance: v.balance - sp.amount, paid: v.paid + sp.amount });
  escrows.set(sp.id, { ...sp, status: 'paid', closed: t });
  ctx.payouts.push({ kind: 'vault', id: sp.id, to: sp.to, amount: sp.amount });
}

// Locks whose time ran out by the seal time t: the XPC go back to the payer (deterministic, in id order).
// room — how many payouts this seal may still carry; the rest stay open and go with the next seals (audit C-3).
export function expireLocks(escrows, t, payouts, room = Infinity) {
  for (const e of [...escrows.values()].filter((x) => x.type === 'htlc' && x.status === 'open' && t >= x.until).sort((a, b) => (a.id < b.id ? -1 : 1))) {
    if (room-- <= 0) return;
    escrows.set(e.id, { ...e, status: 'refunded', closed: t, by: null });
    payouts.push({ kind: 'htlc-refund', id: e.id, to: e.payer, amount: e.amount });
  }
  for (const e of [...escrows.values()].filter((x) => x.type === 'later' && x.status === 'open' && t >= x.at).sort((a, b) => (a.id < b.id ? -1 : 1))) {
    if (room-- <= 0) return;
    escrows.set(e.id, { ...e, status: 'paid', closed: t });
    payouts.push({ kind: 'later', id: e.id, to: e.to, amount: e.amount });
  }
}

// XPC held by the network for deals, locks and vaults (counted apart from circulating)
export const heldOf = (escrows) => [...escrows.values()].reduce((s, e) => s + (e.type === 'vault' ? e.balance : e.type === 'vspend' || e.type === 'sub' ? 0 : e.status === 'open' ? e.amount : 0), 0);

export { subtract };
