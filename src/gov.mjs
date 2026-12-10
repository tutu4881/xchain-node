// xchain · stake voting on network changes
//
//   proposal { kind:'proposal', from, title, changes:{ parameter: value }, version }
//            Whoever has ≥ proposalMinStake staked may propose. One open proposal per address.
//            changes — new values of parameters from the CHANGEABLE list (within safe bounds);
//            version — a new protocol number (code upgrade) or null. It can have no changes at all — just a poll.
//
//   ballot   { kind:'ballot', from, proposal, choice: 'yes' | 'no' | 'abstain' }
//            A vote weighs as much XPC as the address has staked. A validator also votes with the stake of those
//            who delegated to it and did not vote themselves. While the vote is on,
//            a vote can be changed — the last one counts.
//
// Result (deterministic, with the first seal after the vote ends):
//   quorum   — ≥ quorumPct % of all stake voted
//   accepted — «yes» > 2/3 of («yes» + «no»)  (passFrac)
//   then     — the change turns on after activationDelayMs (there is time to update nodes).
//
// The 100 million cap and the reward schedule cannot be changed EVEN by a vote — they are not in CHANGEABLE.

import { hash, canon, isHash, isPub, verifySig, addressOf } from './crypto.mjs';
import { XError, hasWork, doWork } from './x.mjs';
import { UNIT } from './params.mjs';

const bad = (m) => { throw new XError(m); };
const SEC = 1000, MIN = 60 * SEC, HOUR = 60 * MIN, DAY = 24 * HOUR;

// What can be changed by a vote and within which bounds (so a mistake or a plot cannot «kill» the network).
export const CHANGEABLE = {
  epochMs: { min: MIN, max: 7 * DAY, kind: 'time', name: 'epoch length' },
  unbondMs: { min: HOUR, max: 60 * DAY, kind: 'time', name: 'stake unbonding' },
  jailMs: { min: HOUR, max: 365 * DAY, kind: 'time', name: 'exclusion for a double vote' },
  slashPct: { min: 1, max: 50, kind: 'int', name: '% of stake for a double vote' },
  minStake: { min: 1 * UNIT, max: 1_000_000 * UNIT, kind: 'xpc', name: 'minimum validator stake' },
  minDelegation: { min: 1, max: 10_000 * UNIT, kind: 'xpc', name: 'minimum delegation' },
  maxCommission: { min: 0, max: 50, kind: 'int', name: 'highest validator commission, %' },
  capPct: { min: 5, max: 100, kind: 'int', name: 'weight cap of one validator, %' },
  capFrom: { min: 3, max: 21, kind: 'int', name: 'weight cap applies from N validators' },
  missPct: { min: 1, max: 90, kind: 'int', name: 'allowed missed turns, %' },
  nickFee: { min: 1, max: 1_000 * UNIT, kind: 'xpc', name: 'nick fee' },
  tokenFee: { min: 0, max: 100_000 * UNIT, kind: 'xpc', name: 'token issue fee' },
  tokenDeposit: { min: 0, max: 100_000 * UNIT, kind: 'xpc', name: 'token deposit (refundable)' },
  padDeposit: { min: 0, max: 1_000_000 * UNIT, kind: 'xpc', name: 'launchpad deposit (refundable)' },
  relayDeposit: { min: 0, max: 100_000 * UNIT, kind: 'xpc', name: 'messenger relay deposit (refundable)' },
  nickSalePermille: { min: 0, max: 50, kind: 'int', name: 'nick sale fee, ‰' },
  offerMaxMs: { min: HOUR, max: 90 * DAY, kind: 'time', name: 'longest nick sale offer' },
  ratePerSec: { min: 1, max: 1000, kind: 'int', name: 'transfers/s per address' },
  workMaxExtra: { min: 0, max: 6, kind: 'int', name: 'how many bits work grows under load' },
  heartbeatMs: { min: 5 * SEC, max: HOUR, kind: 'time', name: 'heartbeat without transfers' },
  guardDelayMs: { min: HOUR, max: 30 * DAY, kind: 'time', name: 'delay of a protection change without a guardian' },
  recoverDelayMs: { min: HOUR, max: 30 * DAY, kind: 'time', name: 'delay of recovery by guardians' },
  limitWindowMs: { min: HOUR, max: 7 * DAY, kind: 'time', name: 'daily limit window' },
};

export const isProposal = (o) => Boolean(o && typeof o === 'object' && o.kind === 'proposal');
export const isBallot = (o) => Boolean(o && typeof o === 'object' && o.kind === 'ballot');
export const isGovKind = (o) => isProposal(o) || isBallot(o);
export const CHOICES = ['yes', 'no', 'abstain'];

// Checking changes: only allowed parameters, integers, within bounds. dev = true — test network (time bounds do not apply).
export function changesProblem(changes, { dev = false } = {}) {
  if (!changes || typeof changes !== 'object' || Array.isArray(changes)) return 'changes are damaged';
  for (const [k, v] of Object.entries(changes)) {
    const c = CHANGEABLE[k];
    if (!c) return `«${k}» cannot be changed by a vote${/supply|reward|decay/i.test(k) ? ' (the cap and the issuance are forever)' : ''}`;
    if (!Number.isSafeInteger(v)) return `${c.name}: an integer is needed`;
    const lo = dev && c.kind === 'time' ? SEC : c.min;
    if (v < lo || v > c.max) return `${c.name}: from ${lo} to ${c.max}`;
  }
  return null;
}

// ───────────── proposal ─────────────

const P_KEYS = ['v', 'kind', 'net', 'from', 'title', 'changes', 'version', 'time', 'z', 'u', 'i'].sort().join(',');
const pBody = (o) => ({ v: o.v, kind: o.kind, net: o.net, from: o.from, title: o.title, changes: o.changes, version: o.version, time: o.time });

export function makeProposal(kp, { net, title, changes = {}, version = null, time = Date.now() }, w) {
  const body = { v: 1, kind: 'proposal', net, from: kp.pub, title, changes, version, time };
  const z = hash(canon(body));
  return { ...body, z, u: kp.sign(z), i: doWork(z, w) };
}

export function checkProposal(o, w, opts) {
  if (!isProposal(o) || Array.isArray(o) || Object.keys(o).sort().join(',') !== P_KEYS) bad('proposal is damaged');
  if (o.v !== 1 || !isHash(o.net) || !isPub(o.from) || !Number.isSafeInteger(o.time)) bad('proposal is damaged');
  if (typeof o.title !== 'string' || !o.title.trim() || [...o.title].length > 140) bad('proposal title — 1…140 characters');
  const cp = changesProblem(o.changes, opts);
  if (cp) bad(cp);
  if (o.version !== null && (!Number.isSafeInteger(o.version) || o.version < 2)) bad('protocol version — an integer ≥ 2');
  if (hash(canon(pBody(o))) !== o.z) bad('proposal z does not match its data');
  if (!verifySig(o.from, o.z, o.u)) bad('proposal signature is invalid');
  if (!hasWork(o.z, o.i, w)) bad('the proposal has no work');
  return addressOf(o.from);
}

// ───────────── vote ─────────────

const B_KEYS = ['v', 'kind', 'net', 'from', 'proposal', 'choice', 'time', 'z', 'u', 'i'].sort().join(',');
const bBody = (o) => ({ v: o.v, kind: o.kind, net: o.net, from: o.from, proposal: o.proposal, choice: o.choice, time: o.time });

export function makeBallot(kp, { net, proposal, choice, time = Date.now() }, w) {
  const body = { v: 1, kind: 'ballot', net, from: kp.pub, proposal, choice, time };
  const z = hash(canon(body));
  return { ...body, z, u: kp.sign(z), i: doWork(z, w) };
}

export function checkBallot(o, w) {
  if (!isBallot(o) || Array.isArray(o) || Object.keys(o).sort().join(',') !== B_KEYS) bad('vote is damaged');
  if (o.v !== 1 || !isHash(o.net) || !isPub(o.from) || !isHash(o.proposal) || !Number.isSafeInteger(o.time)) bad('vote is damaged');
  if (!CHOICES.includes(o.choice)) bad('vote: yes, no or abstain');
  if (hash(canon(bBody(o))) !== o.z) bad('vote z does not match its data');
  if (!verifySig(o.from, o.z, o.u)) bad('vote signature is invalid');
  if (!hasWork(o.z, o.i, w)) bad('the vote has no work');
  return addressOf(o.from);
}

// ───────────── tally ─────────────
// stakes: Map(validator key → { total, by: Map(address → units) }) — from stake.mjs.
// votes:  Map(address → 'yes' | 'no' | 'abstain').
// A delegator who did not vote «follows» their validator (the address of the validator key), if it voted.
export function tally(stakes, votes) {
  const sum = { yes: 0, no: 0, abstain: 0 };
  let total = 0;
  for (const [pub, e] of stakes) {
    const vAddr = addressOf(pub);
    const vChoice = votes.get(vAddr) ?? null;
    for (const [addr, n] of e.by) {
      total += n;
      const c = votes.get(addr) ?? vChoice;
      if (c) sum[c] += n;
    }
  }
  return { ...sum, total };
}

export function verdict(t, { quorumPct, passFrac: [num, den] }) {
  const voted = t.yes + t.no + t.abstain;
  const quorum = t.total > 0 && voted * 100 >= quorumPct * t.total;
  const pass = quorum && t.yes * den > num * (t.yes + t.no);
  return { voted, quorum, pass };
}

export const toText = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
