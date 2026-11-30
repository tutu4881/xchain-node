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
// How it goes into a seal (deterministic, the same in all nodes), just like recovery by guardians:
//   open    — the seal burns amount of the buyer's free tokens (not staked, not the ones being unlocked);
//   release / refund — the seal mints the same number of new numbers to the recipient (lines at the end of mint.outs,
//             their count goes into mint.rec together with recoveries). The amount of XPC in the network does not change:
//             while the deal is open, these XPC are «in escrow» (counted separately).

import { hash, canon, isHash, isPub, isAddress, verifySig, addressOf } from './crypto.mjs';
import { XError, hasWork, doWork } from './x.mjs';
import { subtract, count, normalize } from './ranges.mjs';

const bad = (m) => { throw new XError(m); };

export const ESCROW_TTL = 10 * 60_000;            // an action that waited over 10 min is not taken
export const MAX_ESCROW_DAYS = 365;
export const MAX_OPEN_ESCROWS = 10_000;           // so deals cannot flood memory
export const MAX_PER_PAYER = 100;                 // open deals per buyer
const OPS = ['open', 'ship', 'dispute', 'claim', 'release', 'refund'];
const ARGS = { open: ['amount', 'arbiter', 'memo', 'quiet', 'to', 'until'], ship: ['id', 'note'], dispute: ['id', 'note'], claim: ['id'], release: ['id'], refund: ['id'] };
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
  } else {
    if (!isHash(a.id)) bad('bad deal id');
    if ('note' in a && (typeof a.note !== 'string' || [...a.note].length > 140 || CONTROL.test(a.note))) bad('note — up to 140 characters, no invisible ones');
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
  if (o.op === 'open') {
    if (escrows.has(o.z)) bad('this deal already exists');
    const open = [...escrows.values()].filter((e) => e.status === 'open');
    if (open.length >= MAX_OPEN_ESCROWS) bad('too many open deals in the network — try later');
    if (open.filter((e) => e.payer === who).length >= MAX_PER_PAYER) bad(`you already have ${MAX_PER_PAYER} open deals`);
    const free = freeOf(ctx.L, who, ctx.maturing);
    if (free.reduce((s, u) => s + count(u.ranges), 0) < a.amount) bad('not enough free XPC for the deal');
    let left = a.amount;
    for (const u of free) {
      if (left <= 0) break;
      const take = lowest(u.ranges, left);
      ctx.L.burn(u.parent, take, o.z);
      left -= count(take);
    }
    escrows.set(o.z, { id: o.z, payer: who, to: a.to, arbiter: a.arbiter, amount: a.amount, until: a.until, memo: a.memo, quiet: a.quiet, stage: 'paid', shipped: null, shipNote: '', disputed: null, disputeNote: '', status: 'open', opened: t, closed: null, by: null });
    return { op: 'open', id: o.z };
  }
  const e = escrows.get(a.id);
  if (!e) bad('no such deal');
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

export const heldOf = (escrows) => [...escrows.values()].filter((e) => e.status === 'open').reduce((s, e) => s + e.amount, 0);

export { subtract };
