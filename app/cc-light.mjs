// xchain console · light client: the wallet checks validator signatures itself.
//
// Trust anchor: the epoch-change seal pinned into this copy (app/cc-checkpoint.mjs) and the validator set it names.
// From there the wallet walks forward: every later epoch-change seal must carry votes of > 2/3 of the stake of the set
// before it, and it names the next set. With the current set known, any seal (and so any transfer in it) is checked
// on this computer: seal hash, author signature, and final votes (Ed25519 + ML-DSA-87 each) weighing > 2/3.
//
// A node cannot skip an epoch to make old keys count: inside an epoch every seal is younger than the epoch start +
// epochMs (seal times are signed content), so a seal from a later epoch checked against an older set is caught by its
// time. The verified sets are cached in ~/.xchain/light-<net>.json, so later runs fetch only new epochs.
//
// What this does not prove: that a coin was not spent later than the node admits (ask several nodes for that), and
// anything sealed before the checkpoint.

import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { hash, canon, verifySig } from '../sdk/xcrypto.mjs';
import { CHECKPOINT } from './cc-checkpoint.mjs';

export const EPOCH_MS = 6 * 3600_000;   // mainnet rule unless the checkpoint says otherwise (gov can change it: pin a new release)
const KEEP = 400;                        // epochs kept in the cache (100 days)

const sealKey = (s) => hash(canon({ net: s.net, h: s.h, prev: s.prev, time: s.time, xs: s.xs, next: s.next, mint: s.mint }));
const sealBody = (s) => ({ v: s.v, net: s.net, h: s.h, prev: s.prev, r: s.r, proposer: s.proposer, xs: s.xs, next: s.next, mint: s.mint, time: s.time });
const voteDigest = (net, h, r, kind, key) => hash(`xchain/vote|${net}|${h}|${r}|${kind}|${key}`);
const total = (set) => set.reduce((s, v) => s + v.weight, 0);
const quorum = (set) => Math.floor((2 * total(set)) / 3) + 1;
const mintId = (net, h, i, to, ranges) => hash(canon({ kind: 'mint', net, h, i, to, ranges }));

export class LightError extends Error {}
const fail = (m) => { throw new LightError(m); };

// A seal and its certificate against a known set. Returns who signed and their weight.
export async function checkCert(seal, votes, set, net) {
  if (!seal || seal.net !== net) fail('the seal is from another network');
  if (hash(canon(sealBody(seal))) !== seal.z) fail(`seal #${seal.h}: its hash does not match its content`);
  const w = new Map(set.map((v) => [v.pub, v.weight]));
  if (!w.has(seal.proposer)) fail(`seal #${seal.h}: the author is not a validator of this epoch`);
  if (!(await verifySig(seal.proposer, seal.z, seal.u))) fail(`seal #${seal.h}: the author's signature is invalid`);
  if (!Array.isArray(votes) || !votes.length) fail(`seal #${seal.h}: the node gave no votes (it may keep only recent ones)`);
  const key = sealKey(seal);
  const seen = new Set();
  let weight = 0;
  for (const v of votes) {
    if (v.kind !== 'com' || v.r !== votes[0].r || v.h !== seal.h || v.seal !== key) fail(`seal #${seal.h}: a vote is not a final vote for this seal`);
    if (!w.has(v.voter)) fail(`seal #${seal.h}: a vote from someone who is not a validator of this epoch`);
    if (seen.has(v.voter)) continue;
    if (!(await verifySig(v.voter, voteDigest(net, v.h, v.r, v.kind, v.seal), v.u))) fail(`seal #${seal.h}: a vote signature is invalid`);
    seen.add(v.voter);
    weight += w.get(v.voter);
  }
  if (weight < quorum(set)) fail(`seal #${seal.h}: votes weigh ${weight} of ${total(set)}, more than 2/3 needed`);
  return { key, signers: seen.size, of: set.length, weight, total: total(set), pct: Math.floor((weight / total(set)) * 1000) / 10 };
}

// get(path) → JSON from a node of the pinned network (throws when none answers; a 404 gives { __status: 404 })
export function makeLight({ home, net, get }) {
  const file = () => join(home, `light-${net().slice(0, 12)}.json`);
  let st = null;

  function load() {
    if (st && st.net === net()) return st;
    let c = null;
    try { c = JSON.parse(readFileSync(file(), 'utf8')); } catch { /* first run */ }
    // a test network has no pinned checkpoint: XCHAIN_LIGHT_TOFU=1 takes the node's one on first use (see init())
    const pinned = CHECKPOINT && CHECKPOINT.net === net() ? CHECKPOINT : c?.tofu && c.net === net() ? c.tofu : null;
    if (!pinned) return (st = null);
    // the cache counts only if it starts at (or after) the pinned seal of this copy
    if (!c || c.net !== net() || !Array.isArray(c.epochs) || !c.epochs.length || c.epochs[c.epochs.length - 1].h < pinned.h) {
      c = { net: net(), from: pinned.h, tofu: c?.tofu, epochMs: pinned.epochMs ?? EPOCH_MS, epochs: [{ h: pinned.h, key: pinned.seal, time: pinned.time, set: pinned.set }] };
    }
    return (st = c);
  }
  function save() {
    st.epochs = st.epochs.slice(-KEEP);
    try { mkdirSync(home, { recursive: true }); writeFileSync(file(), JSON.stringify(st)); } catch { /* read-only: works without the cache */ }
  }
  const available = () => Boolean(load());
  const epochMs = () => load()?.epochMs ?? (CHECKPOINT?.net === net() ? CHECKPOINT.epochMs : null) ?? EPOCH_MS;
  // Test networks only: trust the node's checkpoint on first use (never for a network with a pinned one).
  async function init() {
    if (load() || process.env.XCHAIN_LIGHT_TOFU !== '1') return available();
    const cp = await get('/checkpoint');
    if (!cp?.set || cp.cert === undefined) return false;
    const v = await get('/validators').catch(() => ({}));
    const ms = Number.isSafeInteger(v.epochMs) && v.epochMs > 0 ? v.epochMs : EPOCH_MS;
    st = { net: net(), from: cp.h, epochMs: ms, tofu: { net: net(), h: cp.h, seal: cp.seal, time: cp.time, set: cp.set, epochMs: ms }, epochs: [{ h: cp.h, key: cp.seal, time: cp.time, set: cp.set }] };
    save();
    return true;
  }
  const last = () => load()?.epochs.at(-1) ?? null;

  // The set for height h: the newest verified epoch seal below h.
  function epochFor(h) {
    const es = load()?.epochs ?? [];
    let e = null;
    for (const x of es) if (x.h < h) e = x;
    return e;
  }

  // Walk the epoch seals forward from the last verified one. onStep(h) for progress.
  async function sync(onStep = () => {}) {
    await init();
    if (!load()) fail('this copy has no checkpoint for this network');
    for (let guard = 0; guard < 200; guard++) {
      const from = last();
      const r = await get(`/epochs?after=${from.h}`);
      if (r.__status === 404) fail('the node does not serve certificates yet (it needs an update)');
      const list = r.epochs ?? [];
      for (const e of list) {
        const cur = last();
        const s = e.seal;
        if (!s || s.next === null || !(s.h > cur.h)) fail('the node gave epoch seals out of order');
        if (s.time < cur.time + epochMs()) fail(`seal #${s.h} closes an epoch too early — not a valid epoch change`);
        // The seal just before it must still be in the old epoch: if the node hid an epoch change, that seal is
        // younger than the old epoch allows (its time is signed content).
        if (s.h - 1 > cur.h) {
          const p = await get(`/cert/${s.h - 1}`);
          if (p.__status === 404) fail(`no certificate for seal #${s.h - 1}`);
          await checkCert(p.seal, p.votes, cur.set, net());
          if (p.seal.next !== null || p.seal.time >= cur.time + epochMs()) fail(`an epoch change before seal #${s.h} is missing — the node hid it`);
        }
        await checkCert(s, e.votes, cur.set, net());
        st.epochs.push({ h: s.h, key: sealKey(s), time: s.time, set: s.next });
        onStep(s.h);
      }
      save();
      if (!r.more) return { epoch: last(), height: r.height, walked: st.epochs.length };
    }
    fail('too many epochs in one go');
  }

  // Check one seal against the verified sets. The wallet must have synced up to it.
  async function seal(h) {
    await init();
    if (!load()) fail('this copy has no checkpoint for this network');
    const pin = load().epochs[0];
    if (h <= pin.h) return { old: true, h, note: `sealed before the checkpoint #${pin.h} — only cross-checked by nodes` };
    const c = await get(`/cert/${h}`);
    if (c.__status === 404) fail(`no seal #${h} on this node`);
    let e = epochFor(h);
    // past the verified sets (a newer epoch the cache does not have yet): walk forward first
    if (c.seal.time >= e.time + epochMs()) { await sync(); e = epochFor(h); }
    const closes = c.seal.next !== null;
    if (closes ? !load().epochs.some((x) => x.h === h && x.key === sealKey(c.seal)) : c.seal.time >= e.time + epochMs()) {
      fail(`seal #${h} does not fit the validator sets this node shows — an epoch change is missing`);
    }
    const r = await checkCert(c.seal, c.votes, e.set, net());
    return { ...r, h, seal: c.seal, epochH: e.h };
  }

  // Check that action id is inside a seal certified by the validators.
  async function action(id) {
    const x = await get(`/x/${id}`);
    if (x.state !== 'final' || !x.h) return { final: false, state: x.state ?? 'unknown' };
    const r = await seal(x.h);
    if (r.old) return { final: true, ...r };
    if (!r.seal.xs.includes(id)) fail(`the node says seal #${x.h}, but that seal does not contain ${id.slice(0, 12)}…`);
    return { final: true, ...r };
  }

  // A reward: the seal must mint exactly these units to this address.
  async function reward(parent, h, to, ranges) {
    const r = await seal(h);
    if (r.old) return r;
    const i = r.seal.mint.outs.findIndex((o, k) => mintId(net(), h, k, o.to, o.ranges) === parent);
    if (i < 0 || r.seal.mint.outs[i].to !== to) fail(`reward for seal #${h} is not in that seal`);
    return r;
  }

  return { available, init, sync, seal, action, reward, last, checkpoint: () => load()?.epochs[0] ?? null };
}
