// xchain · stake, rewards, penalties
//
// Stake = unspent tokens in an X with lock = the validator key. It is counted only from the FINAL lattice,
// so all nodes get the same numbers.
//
// Unlocked tokens (an X «to self» from staked ones) still «mature» for unbondMs: they cannot be
// transferred, and a penalty for an offence committed before unlocking reaches them too.
//
// The next epoch's set: stake ≥ minStake, not excluded (double vote — for jailMs,
// downtime — for one epoch), by descending stake, at most 21; weight = number of XPC units,
// but no more than capPct % of the total when there are ≥ capFrom validators.

import { outputsOf, senderOf } from './x.mjs';
import { subtract, count, normalize } from './ranges.mjs';
import { addressOf } from './crypto.mjs';
import { MAX_VALIDATORS } from './seal.mjs';

// Unlock: an X to self without lock that takes tokens from a staked X. Returns the key they were unlocked from.
export function unbondingFrom(L, x) {
  if (!x || x.genesis || x.mint || x.lock || x.to !== senderOf(x)) return null;
  for (const m of x.moves) {
    const p = L.xs.get(m.parent);
    if (p?.lock) return p.lock;
  }
  return null;
}

// validator pub → { total, by: Map(address → tokens) }
export function stakesOf(L) {
  const m = new Map();
  for (const id of L.order) {
    const x = L.xs.get(id);
    if (!x.lock) continue;
    const c = count(subtract(outputsOf(x), L.spentOf(id)));
    if (!c) continue;
    const e = m.get(x.lock) ?? { total: 0, by: new Map() };
    e.total += c;
    e.by.set(x.to, (e.by.get(x.to) ?? 0) + c);
    m.set(x.lock, e);
  }
  return m;
}

// Weight cap: when there are ≥ capFrom validators, none has more than capPct % of the total weight.
// Extra weight is simply «cut off» (the stake stays, the reward is split by the set's weight).
export function capWeights(list, { capPct, capFrom }) {
  if (list.length < capFrom) return list;
  const out = list.map((v) => ({ ...v }));
  for (let k = 0; k < out.length; k++) {
    const total = out.reduce((s, v) => s + v.weight, 0);
    const cap = Math.floor((total * capPct) / 100);
    const over = out.filter((v) => v.weight > cap);
    if (!over.length) break;
    // Cut the heaviest down to the cap so that after the cut their share is exactly capPct %.
    const light = out.filter((v) => v.weight <= cap).reduce((s, v) => s + v.weight, 0);
    const lim = Math.max(1, Math.floor((light * capPct) / (100 - capPct * over.length)));
    if (100 - capPct * over.length <= 0) break;
    for (const v of over) v.weight = Math.min(v.weight, lim);
  }
  return out;
}

export function nextSet(L, { minStake, fallback, exclude = new Set(), capPct = 100, capFrom = Infinity }) {
  const list = [...stakesOf(L)]
    .filter(([pub, e]) => e.total >= minStake && !exclude.has(pub))
    .map(([pub, e]) => ({ pub, weight: e.total }))
    .sort((a, b) => b.weight - a.weight || (a.pub < b.pub ? -1 : 1))
    .slice(0, MAX_VALIDATORS);
  return list.length ? capWeights(list, { capPct, capFrom }) : fallback;
}

// ───────────── rewards ─────────────

// Split amount whole tokens between recipients in proportion to their share (largest remainder method).
// Integers only (BigInt): a share is an integer «weight», amount × weight / sum of weights is exact,
// so any other node implementation (in any language) gets the same numbers down to one unit.
export function split(amount, shares) {
  const A = BigInt(amount);
  const W = shares.reduce((s, x) => s + BigInt(x.share), 0n);
  if (W <= 0n) return [];
  const rows = shares.map((x) => {
    const num = A * BigInt(x.share);
    return { to: x.to, n: num / W, rem: num % W };
  });
  let left = A - rows.reduce((s, r) => s + r.n, 0n);
  for (const r of [...rows].sort((a, b) => (b.rem > a.rem ? 1 : b.rem < a.rem ? -1 : a.to < b.to ? -1 : 1))) {
    if (left <= 0n) break;
    r.n += 1n;
    left -= 1n;
  }
  return rows.filter((r) => r.n > 0n).map((r) => ({ to: r.to, n: Number(r.n) })).sort((a, b) => (a.to < b.to ? -1 : 1));
}

// Seal reward to validator v: commission % — to the validator's address, the rest — to those who staked on it.
// Integer weights: validator — commission × stake, delegator — (100 − commission) × their units (sum = 100 × stake).
// Tokens are new numbers starting from startId. Returns [{ to, ranges }].
// At most maxLines lines (audit C-3): beyond that the smallest shares of this seal go to the validator's line.
export function rewardOuts(L, { validator, amount, commission, startId, maxLines = Infinity }) {
  if (amount <= 0) return [];
  const e = stakesOf(L).get(validator);
  const vAddr = addressOf(validator);
  const shares = !e
    ? [{ to: vAddr, share: 1 }]
    : [{ to: vAddr, share: commission * e.total }, ...[...e.by].map(([to, c]) => ({ to, share: (100 - commission) * c }))];
  const merged = new Map();
  for (const s of shares) merged.set(s.to, (merged.get(s.to) ?? 0) + s.share);
  let next = startId;
  let rows = split(amount, [...merged].map(([to, share]) => ({ to, share })));
  if (rows.length > maxLines) {
    const big = rows.filter((r) => r.to !== vAddr).sort((a, b) => b.n - a.n || (a.to < b.to ? -1 : 1)).slice(0, maxLines - 1);
    rows = [...big, { to: vAddr, n: amount - big.reduce((s, r) => s + r.n, 0) }].sort((a, b) => (a.to < b.to ? -1 : 1));
  }
  return rows.map((r) => {
    const ranges = [[next, next + r.n - 1]];
    next += r.n;
    return { to: r.to, ranges };
  });
}

// ───────────── penalties ─────────────

// The largest k numbers from a set of ranges (deterministic).
export function topTokens(ranges, k) {
  const out = [];
  for (const [a, b] of [...ranges].sort((x, y) => y[0] - x[0])) {
    if (k <= 0) break;
    const take = Math.min(k, b - a + 1);
    out.push([b - take + 1, b]);
    k -= take;
  }
  return normalize(out);
}
