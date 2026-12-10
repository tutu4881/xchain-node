// xchain · X — the unit of the network (instead of a block)
//
// Every X is a point where two lines cross:
//
//   account line   prev  ──►  X  (seq = number of this account's X: 1, 2, 3…)
//   token line     moves ──►  X  (where the tokens came from: the X that earlier gave them to the sender)
//
//   {
//     v: 1,
//     net:   genesis hash (an X from another network does not fit here)
//     from:  the sender's public key
//     seq:   number of the X in the sender's line
//     prev:  the sender's previous X (null for the first)
//     to:    the recipient's address
//     moves: [{ parent: X, ranges: [[7,7],[17,17]] }, …]   where from and which tokens
//     time:  ms
//     hold:  undo window, ms (0 = instant, cannot be undone)
//     lock:  null or a validator key — then it is STAKE: the tokens are locked to oneself (to = sender)
//            and give weight to this validator. Locked tokens can only be returned to oneself.
//     co:    null or a guardian's second signature { by, u } over z (src/guard.mjs) — needed when a transfer
//            goes over the account's daily limit. Not part of z: the guardian signs a finished X.
//     memo:  (v: 2 only) payment reference — up to 140 characters, e.g. «order 1842». A shop or a service
//            uses it to find what the money came for (GET /payments/:address?memo=…). Signed together with everything else.
//     z:     hash(everything above except co)  — fingerprint
//     u:     signature(z)                       — «this really is the key's owner»
//     i:     work: hash(z:i) starts with N zero bits — spam protection instead of a fee
//   }

import { hash, canon, isHash, isPub, isAddress, verifySig, addressOf } from './crypto.mjs';
import { isRangeList, normalize, count } from './ranges.mjs';
import { nickFieldProblem } from './nick.mjs';
import { checkCosign } from './guard.mjs';

export class XError extends Error {
  constructor(msg, kind = 'invalid') {
    super(msg);
    this.kind = kind; // invalid | missing | duplicate | conflict
  }
}
export const bad = (msg, kind) => { throw new XError(msg, kind); };

export const MAX_MOVES = 16;
export const MAX_HOLD = 24 * 3600_000; // the undo window — no longer than a day
const X_KEYS = ['v', 'net', 'from', 'seq', 'prev', 'to', 'moves', 'time', 'hold', 'lock', 'nick', 'co', 'z', 'u', 'i'].sort().join(',');
const X2_KEYS = ['v', 'net', 'from', 'seq', 'prev', 'to', 'moves', 'time', 'hold', 'lock', 'nick', 'memo', 'co', 'z', 'u', 'i'].sort().join(',');
export const MAX_MEMO = 140;
const MEMO_BAD = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/;
export const memoProblem = (m) => (typeof m !== 'string' || !m.trim() || [...m].length > MAX_MEMO || MEMO_BAD.test(m) ? `payment reference — 1 to ${MAX_MEMO} characters, no invisible ones` : null);

// nick: null or a nick action (src/nick.mjs) — takes/buys a nick together with this transfer, atomically.
const bodyOf = (x) => (x.v === 2
  ? { v: 2, net: x.net, from: x.from, seq: x.seq, prev: x.prev, to: x.to, moves: x.moves, time: x.time, hold: x.hold, lock: x.lock, nick: x.nick, memo: x.memo }
  : { v: x.v, net: x.net, from: x.from, seq: x.seq, prev: x.prev, to: x.to, moves: x.moves, time: x.time, hold: x.hold, lock: x.lock, nick: x.nick });
const genesisBodyOf = (g) => ({ v: g.v, genesis: g.genesis, to: g.to, ranges: g.ranges, time: g.time, note: g.note });

// ───────────── genesis: the first X, where all tokens come from ─────────────

// time — the moment the network starts: epochs and reward years count from it.
export function makeGenesis({ to, ranges, time = Date.now(), note = '' }) {
  const body = { v: 1, genesis: true, to, ranges, time, note };
  return { ...body, z: hash(canon(body)) };
}

export function checkGenesis(g) {
  if (!g || g.genesis !== true || g.v !== 1) bad('this is not the genesis');
  if (!isAddress(g.to) || !isRangeList(g.ranges) || !Number.isSafeInteger(g.time) || typeof g.note !== 'string') bad('damaged genesis');
  if (hash(canon(genesisBodyOf(g))) !== g.z) bad('the genesis was changed');
}

// Which tokens this X gave to the recipient. Genesis and rewards (mint) simply «have» their tokens.
export const outputsOf = (x) => (x.genesis || x.mint ? x.ranges : normalize(x.moves.flatMap((m) => m.ranges)));
export const senderOf = (x) => (x.genesis || x.mint ? null : addressOf(x.from));

// Reward: an entry that appears in the lattice after seal h. The id comes from the data, no signature:
// its authenticity is guaranteed by the certificate of the seal that lists these rewards.
export const mintId = (net, h, i, to, ranges) => hash(canon({ kind: 'mint', net, h, i, to, ranges }));
export const makeMint = (net, h, i, to, ranges) => ({ mint: true, h, i, to, ranges, z: mintId(net, h, i, to, ranges) });

// ───────────── work (instead of a fee) ─────────────

export const workHash = (z, i) => hash(z + ':' + i);

// Difficulty is in BITS: hash(z:i) must start with bits zero bits (each bit doubles the number of tries).
// 13 bits ≈ 8 thousand tries (fractions of a second), 16 bits ≈ 65 thousand.
export function zeroBits(h) {
  let n = 0;
  for (const ch of h) {
    const v = parseInt(ch, 16);
    if (v === 0) { n += 4; continue; }
    return n + Math.clz32(v) - 28;
  }
  return n;
}
export const hasWork = (z, i, bits) => Number.isSafeInteger(i) && i >= 0 && zeroBits(workHash(z, i)) >= bits;

export function doWork(z, bits) {
  for (let i = 0; ; i++) if (zeroBits(workHash(z, i)) >= bits) return i;
}

// ───────────── creation and checks ─────────────

export function createX(kp, { net, seq, prev, to, moves, time = Date.now(), hold = 0, lock = null, nick = null, memo = null }, work) {
  // with a reference — X version 2; without one — version 1, as before
  const body = memo == null ? { v: 1, net, from: kp.pub, seq, prev, to, moves, time, hold, lock, nick } : { v: 2, net, from: kp.pub, seq, prev, to, moves, time, hold, lock, nick, memo };
  const z = hash(canon(body));
  return { ...body, co: null, z, u: kp.sign(z), i: doWork(z, work) };
}

// Check cache: the same X object (the node keeps it unchanged in the pool) is checked only once.
// Before, the ML-DSA signature of one X was checked again on every lattice rebuild and every seal.
// The key is the object itself (WeakMap): a copy from the network is another object and is checked in full.
// Just in case we compare z, u, i and co: if they were changed, the cache does not apply.
const VERIFIED = new WeakMap();

// Checks the X itself, without knowledge of the rest of the network. Returns the sender's address.
export function checkX(x, work) {
  const hit = x && typeof x === 'object' ? VERIFIED.get(x) : undefined;
  if (hit && hit.work >= work && hit.z === x.z && hit.u === x.u && hit.i === x.i && hit.co === x.co) return hit.sender;
  const sender = checkXFull(x, work);
  VERIFIED.set(x, { work, z: x.z, u: x.u, i: x.i, co: x.co, sender });
  return sender;
}

function checkXFull(x, work) {
  if (!x || typeof x !== 'object' || Array.isArray(x)) bad('the action is damaged');
  if (x.v !== 1 && x.v !== 2) bad('unknown action version');
  if (Object.keys(x).sort().join(',') !== (x.v === 2 ? X2_KEYS : X_KEYS)) bad('the action has extra or missing fields');
  if (x.v === 2) { const mp = memoProblem(x.memo); if (mp) bad(mp); }
  if (!isHash(x.net)) bad('bad net');
  if (!isPub(x.from)) bad('bad sender key');
  if (!Number.isSafeInteger(x.seq) || x.seq < 1) bad('bad seq');
  if (x.seq === 1 ? x.prev !== null : !isHash(x.prev)) bad('prev does not match seq');
  if (!isAddress(x.to)) bad('bad recipient address');
  if (!Number.isSafeInteger(x.time) || x.time < 0) bad('bad time');
  if (!Number.isSafeInteger(x.hold) || x.hold < 0 || x.hold > MAX_HOLD) bad('bad undo window');
  if (x.lock !== null && (!isPub(x.lock) || x.to !== addressOf(x.from))) bad('stake is locked only to yourself and to a validator key');
  if (!Array.isArray(x.moves) || x.moves.length === 0 || x.moves.length > MAX_MOVES) bad('moves are empty or too large');
  let lastParent = '';
  for (const m of x.moves) {
    if (!m || typeof m !== 'object' || Object.keys(m).sort().join(',') !== 'parent,ranges') bad('bad move');
    if (!isHash(m.parent) || m.parent <= lastParent) bad('token parents must be unique and sorted');
    if (!isRangeList(m.ranges)) bad('bad token ranges');
    lastParent = m.parent;
  }
  const all = x.moves.flatMap((m) => m.ranges);
  if (count(normalize(all)) !== count(all)) bad('the same tokens twice in one action');
  const nickProblem = nickFieldProblem(x, count(all), x.net);
  if (nickProblem) bad(nickProblem);
  if (hash(canon(bodyOf(x))) !== x.z) bad('z does not match the data (the action was changed after signing)');
  if (!verifySig(x.from, x.z, x.u)) bad('the signature (u) is not valid');
  if (!hasWork(x.z, x.i, work)) bad(`no proof of work: hash(z:i) must start with ${work} zero bits`);
  checkCosign(x.co, 'x', x.z);
  return addressOf(x.from);
}
