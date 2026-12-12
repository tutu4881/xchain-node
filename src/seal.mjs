// xchain · seals (weighted by stake)
//
// A seal is a list of objects (X and ↩) signed by a validator, which become FINAL:
//
//   {
//     v: 1, net,
//     h:        seal number (1, 2, 3…)
//     prev:     content key of the previous seal (for the first — the genesis z)
//     r:        round (if the author is silent, the round grows and another one is chosen)
//     proposer: the author's key — chosen at random, in proportion to stake, the same in all nodes
//     xs:       object ids in «parents before children» order
//     next:     null; or, in the seal that closes an epoch (its time ≥ epoch start + epochMs) — the next set [{pub, weight}]
//     mint:     { v, outs, fee, rec } — the reward to the author and stakers for the time since the previous seal,
//               then the sales fee (if fee > 0) and rec transfers from recovery by guardians
//     time:     seal time (part of the content: it is voted on too), z = hash(everything above), u = signature(z)
//   xs may be empty — a «heartbeat»: a seal once a minute without transfers, so time moves and epochs change.
//   }
//
// Validator set = [{ pub, weight }], weight — staked tokens (in genesis — 1 each).
// A seal is final when the votes weigh > 2/3 of the set's total weight (certificate).
// Every validator votes only once per height, so two different seals of one height
// cannot both get 2/3 while dishonest ones hold less than 1/3 of the stake.

import { hash, canon, isHash, isPub, isAddress, verifySig } from './crypto.mjs';
import { XError } from './x.mjs';
import { isRangeList } from './ranges.mjs';

const bad = (m) => { throw new XError(m); };

export const MAX_SEAL_XS = 2000;
// Lines of a seal's mint: rewards, the fee, payouts of deals and swaps, refunds, recoveries.
// Audit 2026-12 (C-3): the limit was 64 and nothing kept the content below it. 65 payouts waiting together, or a validator
// with 64 delegators, and no valid seal could be made. And what the chain pays by itself (recoveries, hash locks, scheduled
// and shared payments that fall due) could not even wait: above 64 at one moment the network would stop for good.
// Now: at most MAX_REWARD_LINES reward lines, at most MAX_DUE_LINES of what is due (the rest goes with the next seals),
// and room for the rest. Up to 64 lines a seal is exactly as before, so old seals and old nodes agree with it.
export const MAX_OUTS = 1024;
export const MAX_REWARD_LINES = 500;
export const MAX_DUE_LINES = 200;
export const tooBig = (s) => s.xs.length > MAX_SEAL_XS || (s.mint?.outs.length ?? 0) > MAX_OUTS;
export const MAX_VALIDATORS = 21;

export const totalWeight = (set) => set.reduce((s, v) => s + v.weight, 0);
export const quorumWeight = (set) => Math.floor((2 * totalWeight(set)) / 3) + 1;
export const weightOf = (set, pub) => set.find((v) => v.pub === pub)?.weight ?? 0;

// The seal author for (h, r): random, in proportion to weight, but the same for everyone.
export function proposerFor(set, h, r) {
  let x = parseInt(hash(`xchain/proposer|${h}|${r}`).slice(0, 12), 16) % totalWeight(set);
  for (const v of set) {
    if (x < v.weight) return v.pub;
    x -= v.weight;
  }
  return set[set.length - 1].pub;
}

export function checkSet(set) {
  if (!Array.isArray(set) || set.length === 0 || set.length > MAX_VALIDATORS) bad('bad validator set');
  const seen = new Set();
  for (const v of set) {
    if (!v || Object.keys(v).sort().join(',') !== 'pub,weight' || !isPub(v.pub) || seen.has(v.pub)) bad('bad validator set');
    if (!Number.isSafeInteger(v.weight) || v.weight < 1) bad('bad validator weight');
    seen.add(v.pub);
  }
}

// The validator list from genesis: equal weight 1.
export const genesisSet = (config) => config.validators.map((v) => ({ pub: v.pub, weight: 1 }));

export function checkGenesisValidators(validators) {
  if (!Array.isArray(validators) || validators.length === 0) bad('the network has no validators');
  const seen = new Set();
  for (const v of validators) {
    if (!v || typeof v.name !== 'string' || !isPub(v.pub) || seen.has(v.pub)) bad('bad validator list in genesis');
    seen.add(v.pub);
  }
}

const SEAL_KEYS = ['v', 'net', 'h', 'prev', 'r', 'proposer', 'xs', 'next', 'mint', 'time', 'z', 'u'].sort().join(',');
const bodyOf = (s) => ({ v: s.v, net: s.net, h: s.h, prev: s.prev, r: s.r, proposer: s.proposer, xs: s.xs, next: s.next, mint: s.mint, time: s.time });
// Is every field of a seal what its z says (all but the signature u)? For seals read from this node's own index.
export const sealBodyOk = (s) => hash(canon(bodyOf(s))) === s.z;

// mint = { v: key of the validator that gets the reward, outs: [{ to, ranges }] } — new tokens for this seal.
// v — the author of some round 0..r of this height (whoever first proposed this content).
export function rewardedOk(validators, h, r, v) {
  for (let k = 0; k <= Math.min(r, 1000); k++) if (proposerFor(validators, h, k) === v) return true;
  return false;
}

export function makeSeal(kp, { net, h, prev, r, xs, next = null, mint, time = Date.now() }) {
  const body = { v: 1, net, h, prev, r, proposer: kp.pub, xs, next, mint, time };
  const z = hash(canon(body));
  return { ...body, z, u: kp.sign(z) };
}

// ctx = { net, validators: the set for height s.h }
export function checkSeal(s, { net, validators }) {
  if (!s || typeof s !== 'object' || Array.isArray(s)) bad('seal is damaged');
  if (Object.keys(s).sort().join(',') !== SEAL_KEYS) bad('seal has extra or missing fields');
  if (s.v !== 1 || s.net !== net) bad('seal from another network');
  if (!Number.isSafeInteger(s.h) || s.h < 1 || !Number.isSafeInteger(s.r) || s.r < 0 || s.r > 1e6) bad('bad height or round');
  if (!isHash(s.prev)) bad('bad prev');
  if (!Number.isSafeInteger(s.time) || s.time < 0) bad('bad time');
  if (!Array.isArray(s.xs) || s.xs.length > MAX_SEAL_XS || !s.xs.every(isHash) || new Set(s.xs).size !== s.xs.length) {
    bad('bad list of objects in the seal');
  }
  // Whether the seal closes an epoch is decided by the node from the time (xnode.checkSealContent); here — only the form.
  if (s.next !== null) checkSet(s.next);
  if (!s.mint || typeof s.mint !== 'object' || Object.keys(s.mint).sort().join(',') !== 'fee,outs,rec,v' || !isPub(s.mint.v) || !Array.isArray(s.mint.outs) || s.mint.outs.length > MAX_OUTS
    || !Number.isSafeInteger(s.mint.fee) || s.mint.fee < 0 || !Number.isSafeInteger(s.mint.rec) || s.mint.rec < 0) {
    bad('bad rewards field');
  }
  for (const o of s.mint.outs) {
    if (!o || Object.keys(o).sort().join(',') !== 'ranges,to' || !isAddress(o.to) || !isRangeList(o.ranges)) bad('bad reward');
  }
  if (!rewardedOk(validators, s.h, s.r, s.mint.v)) bad('the reward is not given to a round author of this height');
  if (s.proposer !== proposerFor(validators, s.h, s.r)) bad('the seal was proposed by the wrong validator');
  if (hash(canon(bodyOf(s))) !== s.z) bad('seal z does not match its data');
  if (!verifySig(s.proposer, s.z, s.u)) bad('seal signature is invalid');
}

// Seal content key: what exactly becomes final (+ the next set), regardless of author and round.
// Votes are for the key; the chain of seals also holds by keys (prev = key of the previous one).
// The seal time is part of the content too: epochs, unbonding, exclusions and rewards count from it.
export const sealKey = (s) => hash(canon({ net: s.net, h: s.h, prev: s.prev, time: s.time, xs: s.xs, next: s.next, mint: s.mint }));

// Votes of two kinds (as in Tendermint):
//   pre — preliminary: «this content suits me» (can be given again in every round)
//   com — final: given only after > 2/3 of pre-votes for this content in this round;
//         after it the validator is «locked» on the content
// Seal certificate = final votes weighing > 2/3 in ONE round.
const voteDigest = (net, h, r, kind, key) => hash(`xchain/vote|${net}|${h}|${r}|${kind}|${key}`);

export function makeVote(kp, { net, h, r, kind, key }) {
  return { h, r, kind, seal: key, voter: kp.pub, u: kp.sign(voteDigest(net, h, r, kind, key)) };
}

export function checkVote(v, { net, validators }) {
  if (!v || typeof v !== 'object' || Object.keys(v).sort().join(',') !== 'h,kind,r,seal,u,voter') bad('bad vote');
  if (!Number.isSafeInteger(v.h) || v.h < 1 || !Number.isSafeInteger(v.r) || v.r < 0 || !isHash(v.seal)) bad('bad vote');
  if (v.kind !== 'pre' && v.kind !== 'com') bad('unknown vote kind');
  if (!weightOf(validators, v.voter)) bad('the voter is not a validator of this epoch');
  if (!verifySig(v.voter, voteDigest(net, v.h, v.r, v.kind, v.seal), v.u)) bad('vote signature is invalid');
}

// Certificate: final votes of different validators for exactly this content, in one round, weighing > 2/3.
export function checkCertificate(seal, votes, { net, validators }) {
  if (!Array.isArray(votes) || votes.length === 0 || votes.length > validators.length * 2) bad('bad votes');
  const voters = new Set();
  const key = sealKey(seal);
  for (const v of votes) {
    checkVote(v, { net, validators });
    if (v.h !== seal.h || v.seal !== key) bad('vote for another seal');
    if (v.kind !== 'com' || v.r !== votes[0].r) bad('a certificate must hold final votes of one round');
    voters.add(v.voter);
  }
  const got = [...voters].reduce((s, p) => s + weightOf(validators, p), 0);
  const need = quorumWeight(validators);
  if (got < need) bad(`not enough votes: weight ${got} of ${totalWeight(validators)}, ${need} needed`);
}
