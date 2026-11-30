// xchain · proof of an offence: double vote or double proposal
//
//   v: 1 — { v: 1, kind: 'evidence', net, a: vote, b: vote, z = hash(everything above) }
//   v: 2 — { v: 2, kind: 'evidence', net, a: seal, b: seal, z = hash(everything above) }
//
// v1: a and b were signed by the same validator, at the same height, in the same round, of the same kind,
//     but for DIFFERENT content.
// v2: the round's author signed TWO different seals for the same height and round (double proposal —
//     this way it could split the votes of honest validators). A node writes its own proposals into the signing
//     journal, so after a restart an honest author will not propose different content in the same round.
// An honest validator never does this — so the proof cannot be forged,
// and the proof needs no signature of its own: anyone may send it.
//
// Consequence (applied by a seal, the same in all nodes):
//   • part of the stake of the validator (and of those who staked on it) is burned — specific numbered tokens
//   • the validator is excluded from the set

import { hash, canon, isHash } from './crypto.mjs';
import { XError } from './x.mjs';
import { checkVote, checkSeal, sealKey } from './seal.mjs';

const bad = (m) => { throw new XError(m); };
const KEYS = ['v', 'kind', 'net', 'a', 'b', 'z'].sort().join(',');

export const isEvidence = (o) => Boolean(o && typeof o === 'object' && o.kind === 'evidence');

export function makeEvidence(net, v1, v2) {
  const [a, b] = v1.seal < v2.seal ? [v1, v2] : [v2, v1];
  const body = { v: 1, kind: 'evidence', net, a, b };
  return { ...body, z: hash(canon(body)) };
}

// Double proposal: two seals of one author for the same (h, r).
export function makeProposalEvidence(net, s1, s2) {
  const [a, b] = s1.z < s2.z ? [s1, s2] : [s2, s1];
  const body = { v: 2, kind: 'evidence', net, a, b };
  return { ...body, z: hash(canon(body)) };
}

// Who offended and at what height — without checks (for display and queues).
export const offenderOf = (o) => (o?.v === 2 ? o?.a?.proposer : o?.a?.voter);
export const evidenceHeight = (o) => o?.a?.h;

// ctxFor(h) → { net, validators } for the vote's height. Returns { voter, h }.
export function checkEvidence(o, ctxFor) {
  if (!isEvidence(o) || Object.keys(o).sort().join(',') !== KEYS || (o.v !== 1 && o.v !== 2) || !isHash(o.net)) bad('evidence is damaged');
  if (hash(canon({ v: o.v, kind: o.kind, net: o.net, a: o.a, b: o.b })) !== o.z) bad('evidence z does not match');
  const { a, b } = o;
  if (o.v === 2) {
    if (!a || !b || typeof a !== 'object' || typeof b !== 'object' || a.h !== b.h || a.r !== b.r || a.proposer !== b.proposer) bad('seals from different places — not a double proposal');
    if (!(typeof a.z === 'string' && typeof b.z === 'string' && a.z < b.z)) bad('the evidence holds the same seal (or is not ordered)');
    const ctx = ctxFor(a.h);
    if (!ctx) bad('unknown validator set for this height');
    checkSeal(a, ctx);
    checkSeal(b, ctx);
    if (sealKey(a) === sealKey(b)) bad('the seals have the same content — not an offence');
    return { voter: a.proposer, h: a.h };
  }
  if (!a || !b || a.voter !== b.voter || a.h !== b.h || a.r !== b.r || a.kind !== b.kind) bad('votes from different places — not a double vote');
  if (!(a.seal < b.seal)) bad('the evidence holds the same content (or is not ordered)');
  const ctx = ctxFor(a.h);
  if (!ctx) bad('unknown validator set for this height');
  checkVote(a, ctx);
  checkVote(b, ctx);
  return { voter: a.voter, h: a.h };
}
