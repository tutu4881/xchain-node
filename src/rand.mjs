// xchain · fair randomness (commit → reveal), for games, draws, lotteries
//
// A service first fixes the fingerprint of its secret in the network (commit), not yet knowing the future seal.
// When the next seal after it is final, the service reveals the secret (reveal), and the result is
//   hash('xchain/rand/v1|' + secret + '|' + key of the seal right after the seal with the commit)
// The service could not fit the secret to the seal (it did not know it), the seal's author did not know the secret (saw only the fingerprint).
// Anyone can check: the secret, the fingerprint and the seals are public. If the service does not reveal the secret,
// everyone sees it (the record hangs as «not revealed»).
//
//   commit a: { c, note }    — c = hash(secret) (96 hex), note — what is being drawn (up to 140 characters)
//   reveal a: { id, secret } — id = z of the commit action; secret — 32–128 bytes in hex; only whoever made the commit,
//                              and only once seal commit + 1 is final (then the reveal lands in commit + 2 at the earliest)

import { hash, canon, isHash, isPub, verifySig, addressOf } from './crypto.mjs';
import { XError, hasWork, doWork } from './x.mjs';

const bad = (m) => { throw new XError(m); };
export const RAND_TTL = 10 * 60_000;
const OPS = ['commit', 'reveal'];
const ARGS = { commit: ['c', 'note'], reveal: ['id', 'secret'] };
const KEYS = ['v', 'kind', 'net', 'from', 'op', 'a', 'time', 'z', 'u', 'i'].sort().join(',');
const CONTROL = /[\u0000-\u001f\u007f-\u009f​-‏‪-‮⁦-⁩]/;
const bodyOf = (o) => ({ v: o.v, kind: o.kind, net: o.net, from: o.from, op: o.op, a: o.a, time: o.time });

export const isRandOp = (o) => Boolean(o && typeof o === 'object' && o.kind === 'rand');
export const emptyRands = () => new Map();
export const randResult = (secret, sealKey) => hash(`xchain/rand/v1|${secret}|${sealKey}`);

export function makeRandOp(kp, { net, op, a, time = Date.now() }, work) {
  const body = { v: 1, kind: 'rand', net, from: kp.pub, op, a, time };
  const z = hash(canon(body));
  return { ...body, z, u: kp.sign(z), i: doWork(z, work) };
}

export function checkRandOp(o, work) {
  if (!isRandOp(o) || Array.isArray(o) || Object.keys(o).sort().join(',') !== KEYS) bad('randomness action is damaged');
  if (o.v !== 1 || !isHash(o.net) || !isPub(o.from) || !Number.isSafeInteger(o.time) || o.time < 0) bad('randomness action is damaged');
  if (!OPS.includes(o.op)) bad('unknown randomness action');
  const a = o.a;
  if (!a || typeof a !== 'object' || Array.isArray(a) || Object.keys(a).sort().join(',') !== ARGS[o.op].join(',')) bad(`action ${o.op}: fields ${ARGS[o.op].join(', ')}`);
  if (o.op === 'commit') {
    if (!isHash(a.c)) bad('secret fingerprint — a hash (96 hex)');
    if (typeof a.note !== 'string' || [...a.note].length > 140 || CONTROL.test(a.note)) bad('description — up to 140 characters, no invisible ones');
  } else {
    if (!isHash(a.id)) bad('bad id');
    if (typeof a.secret !== 'string' || !/^(?:[0-9a-f]{2}){32,128}$/.test(a.secret)) bad('secret — 32–128 bytes in hex');
  }
  if (hash(canon(bodyOf(o))) !== o.z) bad('action z does not match its data');
  if (!verifySig(o.from, o.z, o.u)) bad('action signature is invalid');
  if (!hasWork(o.z, o.i, work)) bad('no work');
  return addressOf(o.from);
}

// ctx: { work, height (height of the seal being applied), sealKeyAt(h) → key of final seal h or null }
export function applyRand(o, t, st, ctx) {
  const who = checkRandOp(o, ctx.work);
  if (o.time > t + 10_000) bad('action from the future');
  if (o.time < t - RAND_TTL) bad('action is stale (over 10 min) — sign it again');
  const a = o.a;
  if (o.op === 'commit') {
    if (st.has(o.z)) bad('this record already exists');
    st.set(o.z, { id: o.z, by: who, c: a.c, note: a.note, at: ctx.height, time: t, secret: null, result: null, revealedAt: null });
    return { op: 'commit', id: o.z };
  }
  const r = st.get(a.id) ?? bad('no such record');
  if (r.by !== who) bad('only whoever fixed the secret can reveal it');
  if (r.secret) bad('the secret is already revealed');
  if (hash(a.secret) !== r.c) bad('the secret does not match the fingerprint');
  const key = ctx.sealKeyAt(r.at + 1);
  if (!key || ctx.height < r.at + 2) bad('too early: wait for the next seal after the record');
  st.set(r.id, { ...r, secret: a.secret, result: randResult(a.secret, key), revealedAt: ctx.height });
  return { op: 'reveal', id: r.id };
}
