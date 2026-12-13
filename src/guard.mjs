// xchain · guardians: a limit with a second signature, and access recovery
//
// Three objects (all signed, with work, they go into a seal):
//
//   guard    { kind:'guard', from, n, guardians:[addresses], threshold, limit, co }
//            Account settings. guardians — up to 5 addresses of people you trust;
//            threshold — how many of them must sign a recovery; limit — how many XPC units a day can
//            be transferred to others without a second signature (null — no limit).
//            Turning protection on from nothing — at once. Any change to protection already in force — at once only if
//            a guardian signed it (co); otherwise it takes effect after guardDelayMs (7 days).
//            So a thief with the key cannot turn protection off and drain everything in one day.
//
//   recover  { kind:'recover', account, to, sigs:[{by,u}] }
//            Guardians (≥ threshold) ask to move everything from account to a new address to (the owner lost the words).
//            Runs automatically with the first seal after recoverDelayMs (7 days) — unless the owner cancelled it.
//
//   rcancel  { kind:'rcancel', from, target }
//            The owner (with the account key) cancels a recovery request — protection from a guardians' plot.
//
// The second signature on a transfer is the co field in the X itself: { by: guardian key, u: signature }.

import { hash, canon, isHash, isPub, isAddress, verifySig, addressOf } from './crypto.mjs';
import { XError, hasWork, doWork } from './x.mjs';

const bad = (m) => { throw new XError(m); };
export const MAX_GUARDIANS = 5;

export const isGuard = (o) => Boolean(o && typeof o === 'object' && o.kind === 'guard');
export const isRecover = (o) => Boolean(o && typeof o === 'object' && o.kind === 'recover');
export const isRCancel = (o) => Boolean(o && typeof o === 'object' && o.kind === 'rcancel');
export const isGuardKind = (o) => isGuard(o) || isRecover(o) || isRCancel(o);

const work = (z, i, w) => hasWork(z, i, w);

// ───────────── second signature (guardian's) ─────────────

export const cosignDigest = (kind, z) => hash(`xchain/cosign|${kind}|${z}`);

export function cosign(kp, kind, z) {
  return { by: kp.pub, u: kp.sign(cosignDigest(kind, z)) };
}

export function checkCosign(co, kind, z) {
  if (co === null) return null;
  if (!co || typeof co !== 'object' || Object.keys(co).sort().join(',') !== 'by,u' || !isPub(co.by)) bad('bad second signature');
  if (!verifySig(co.by, cosignDigest(kind, z), co.u)) bad('second signature is invalid');
  return addressOf(co.by);
}

// ───────────── guard ─────────────

const GUARD_KEYS = ['v', 'kind', 'net', 'from', 'n', 'guardians', 'threshold', 'limit', 'time', 'co', 'z', 'u', 'i'].sort().join(',');
const guardBody = (o) => ({ v: o.v, kind: o.kind, net: o.net, from: o.from, n: o.n, guardians: o.guardians, threshold: o.threshold, limit: o.limit, time: o.time });

export function makeGuard(kp, { net, n, guardians = [], threshold = 0, limit = null, time = Date.now() }, w) {
  const body = { v: 1, kind: 'guard', net, from: kp.pub, n, guardians: [...guardians].sort(), threshold, limit, time };
  const z = hash(canon(body));
  return { ...body, co: null, z, u: kp.sign(z), i: doWork(z, w) };
}

export function checkGuard(o, w) {
  if (!isGuard(o) || Array.isArray(o) || Object.keys(o).sort().join(',') !== GUARD_KEYS) bad('protection settings are damaged');
  if (o.v !== 1 || !isHash(o.net) || !isPub(o.from) || !Number.isSafeInteger(o.n) || o.n < 1 || !Number.isSafeInteger(o.time)) bad('protection settings are damaged');
  const me = addressOf(o.from);
  if (!Array.isArray(o.guardians) || o.guardians.length > MAX_GUARDIANS) bad(`no more than ${MAX_GUARDIANS} guardians`);
  if (!o.guardians.every(isAddress) || new Set(o.guardians).size !== o.guardians.length) bad('bad guardian addresses');
  if ([...o.guardians].sort().join() !== o.guardians.join()) bad('guardians must be sorted');
  if (o.guardians.includes(me)) bad('you cannot be your own guardian');
  if (!Number.isSafeInteger(o.threshold) || o.threshold < (o.guardians.length ? 1 : 0) || o.threshold > o.guardians.length) bad(`signatures for recovery — from 1 to ${o.guardians.length}`);
  if (o.limit !== null && (!Number.isSafeInteger(o.limit) || o.limit < 0)) bad('bad limit');
  if (o.limit !== null && !o.guardians.length) bad('a limit with a second signature needs at least one guardian');
  if (hash(canon(guardBody(o))) !== o.z) bad('settings z does not match their data');
  if (!verifySig(o.from, o.z, o.u)) bad('settings signature is invalid');
  if (!work(o.z, o.i, w)) bad('settings have no work');
  checkCosign(o.co, 'guard', o.z);
  return me;
}

// ───────────── recover ─────────────

const REC_KEYS = ['v', 'kind', 'net', 'account', 'to', 'time', 'sigs', 'z', 'i'].sort().join(',');
const recBody = (o) => ({ v: o.v, kind: o.kind, net: o.net, account: o.account, to: o.to, time: o.time });

// One guardian creates the request; the others add their signatures (addRecoverSig).
export function makeRecover({ net, account, to, time = Date.now() }, w) {
  const body = { v: 1, kind: 'recover', net, account, to, time };
  const z = hash(canon(body));
  return { ...body, sigs: [], z, i: doWork(z, w) };
}

// The request comes from somebody else: its z must be the hash of what it says.
export function addRecoverSig(r, kp) {
  if (!isRecover(r) || !Array.isArray(r.sigs) || hash(canon(recBody(r))) !== r.z) bad('request z does not match its data');
  if (r.sigs.some((s) => s.by === kp.pub)) return r;
  return { ...r, sigs: [...r.sigs, cosign(kp, 'recover', r.z)].sort((a, b) => (a.by < b.by ? -1 : 1)) };
}

// Returns the addresses of the guardians who signed.
export function checkRecover(o, w) {
  if (!isRecover(o) || Array.isArray(o) || Object.keys(o).sort().join(',') !== REC_KEYS) bad('recovery request is damaged');
  if (o.v !== 1 || !isHash(o.net) || !isAddress(o.account) || !isAddress(o.to) || o.account === o.to || !Number.isSafeInteger(o.time)) bad('recovery request is damaged');
  if (hash(canon(recBody(o))) !== o.z) bad('request z does not match its data');
  if (!work(o.z, o.i, w)) bad('the request has no work');
  if (!Array.isArray(o.sigs) || o.sigs.length === 0 || o.sigs.length > MAX_GUARDIANS) bad('the request has no guardian signatures');
  const by = o.sigs.map((s) => checkCosign(s, 'recover', o.z));
  if (new Set(by).size !== by.length) bad('a guardian signed twice');
  return by;
}

// ───────────── rcancel ─────────────

const RC_KEYS = ['v', 'kind', 'net', 'from', 'target', 'time', 'z', 'u', 'i'].sort().join(',');
const rcBody = (o) => ({ v: o.v, kind: o.kind, net: o.net, from: o.from, target: o.target, time: o.time });

export function makeRCancel(kp, { net, target, time = Date.now() }, w) {
  const body = { v: 1, kind: 'rcancel', net, from: kp.pub, target, time };
  const z = hash(canon(body));
  return { ...body, z, u: kp.sign(z), i: doWork(z, w) };
}

export function checkRCancel(o, w) {
  if (!isRCancel(o) || Array.isArray(o) || Object.keys(o).sort().join(',') !== RC_KEYS) bad('recovery cancel is damaged');
  if (o.v !== 1 || !isHash(o.net) || !isPub(o.from) || !isHash(o.target) || !Number.isSafeInteger(o.time)) bad('recovery cancel is damaged');
  if (hash(canon(rcBody(o))) !== o.z) bad('cancel z does not match its data');
  if (!verifySig(o.from, o.z, o.u)) bad('cancel signature is invalid');
  if (!work(o.z, o.i, w)) bad('the cancel has no work');
  return addressOf(o.from);
}

// As text between people (owner ↔ guardian): base64url.
export const toText = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
export const fromText = (s) => JSON.parse(Buffer.from(String(s).trim(), 'base64url').toString('utf8'));
