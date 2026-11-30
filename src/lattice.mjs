// xchain · the lattice of X-crossings
//
// There are no blocks and no single queue. There is a set of X, each refers to:
//   • prev   — the sender's previous X          (account line)
//   • parent — the X the tokens came from        (token line, there may be several)
//
// The lattice catches two kinds of conflicts:
//   • the account line forked: two X with the same seq
//   • double spend: the same tokens from one parent spent twice
// For now the X that arrived first wins. Seals settle conflicts for good.

import { checkX, checkGenesis, createX, outputsOf, senderOf, mintId, XError, bad } from './x.mjs';
import { intersect, subtract, normalize, contains, count, fmt, isRangeList } from './ranges.mjs';

// Wallet: build and sign an X that transfers the tokens wanted.
// The node gives only head (the end of the account line) and unspent (where the tokens lie);
// the key and the signature stay in the wallet.
//   lock   — a validator key: this is stake (to must be one's own address)
//   source — which tokens to take: 'free' (free, default), 'locked' (staked — for unlocking), 'any'
export function buildX(kp, { net, work, head, unspent }, to, wanted, { time = Date.now(), hold = 0, lock = null, nick = null, memo = null, source = 'free' } = {}) {
  let rest = normalize(wanted);
  const moves = [];
  // maturing — unlocked, but still in the waiting period: they can only be staked to oneself again.
  const pool = unspent.filter((u) => (source === 'any' ? true : source === 'locked' ? Boolean(u.lock) : !u.lock && !u.maturing));
  for (const u of pool) {
    const take = intersect(u.ranges, rest);
    if (!take.length) continue;
    moves.push({ parent: u.parent, ranges: take });
    rest = subtract(rest, take);
  }
  if (rest.length) {
    const kind = source === 'locked' ? ' (among staked)' : source === 'free' && unspent.some((u) => u.lock) ? ' (among free ones; unlock staked ones first)' : '';
    bad(`tokens ${fmt(rest)} do not belong to ${kp.name ?? 'the sender'}${kind}`);
  }
  moves.sort((a, b) => (a.parent < b.parent ? -1 : 1));
  return createX(kp, { net, seq: head.seq + 1, prev: head.id, to, moves, time, hold, lock, nick, memo }, work);
}

export class XConflict extends XError {
  constructor(msg, existing) {
    super(msg, 'conflict');
    this.existing = existing; // the X it conflicts with
  }
}

export class Lattice {
  constructor(genesis, { work = 4 } = {}) {
    checkGenesis(genesis);
    this.genesis = genesis;
    this.net = genesis.z;
    this.work = work;
    this.xs = new Map([[genesis.z, genesis]]); // id → X
    this.order = [genesis.z];                  // the order in which X reached this node
    this.spent = new Map();                    // parent → [{ ranges, by }]
    this.bySeq = new Map();                    // "address:seq" → id
    this.heads = new Map();                    // address → { seq, id } (end of the account line)
    this.conflicts = [];                       // [{ x, existing, msg }]
    this.maxToken = Math.max(...genesis.ranges.map(([, b]) => b)); // the largest token number that exists
    this.burned = [];                          // [{ parent, ranges, by }] — burned by a penalty
  }

  get size() {
    return this.xs.size;
  }

  // Seal reward: new tokens appear as a separate entry in the lattice (see makeMint).
  mint(rec) {
    if (this.xs.has(rec.z)) bad('this reward already exists', 'duplicate');
    this.xs.set(rec.z, rec);
    this.order.push(rec.z);
    this.maxToken = Math.max(this.maxToken, ...rec.ranges.map(([, b]) => b));
  }

  // Penalty: part of the tokens is «spent» forever by the proof of an offence — nobody can use them any more.
  burn(parent, ranges, by) {
    const list = this.spent.get(parent) ?? [];
    list.push({ ranges, by });
    this.spent.set(parent, list);
    this.burned.push({ parent, ranges, by });
  }

  // An independent copy (the X themselves are immutable, so we copy only the indexes).
  clone() {
    const l = new Lattice(this.genesis, { work: this.work });
    l.xs = new Map(this.xs);
    l.order = [...this.order];
    l.spent = new Map([...this.spent].map(([k, v]) => [k, [...v]]));
    l.bySeq = new Map(this.bySeq);
    l.heads = new Map(this.heads);
    l.conflicts = [...this.conflicts];
    l.maxToken = this.maxToken;
    l.burned = [...this.burned];
    return l;
  }

  head(address) {
    return this.heads.get(address) ?? { seq: 0, id: null };
  }

  spentOf(id) {
    return normalize((this.spent.get(id) ?? []).flatMap((s) => s.ranges));
  }

  // Add an X. Returns the id or throws XError / XConflict.
  add(x) {
    if (x && typeof x.z === 'string' && this.xs.has(x.z)) bad('this action is already in the ledger', 'duplicate');
    const sender = checkX(x, this.work);
    if (x.net !== this.net) bad('action from another network');

    // ── account line ──
    if (x.seq > 1) {
      const p = this.xs.get(x.prev);
      if (!p) bad('unknown prev (the previous action of the sender)', 'missing');
      if (p.genesis || p.mint || p.from !== x.from || p.seq !== x.seq - 1) bad('prev is not the previous action of this account');
    }
    const twin = this.bySeq.get(`${sender}:${x.seq}`);
    if (twin) this.#conflict(x, twin, `account line forked: an X with seq ${x.seq} already exists`);

    // ── token lines ──
    for (const m of x.moves) {
      const p = this.xs.get(m.parent);
      if (!p) bad('unknown parent action of the tokens', 'missing');
      if (p.to !== sender) bad(`tokens ${fmt(m.ranges)} from that action do not belong to the sender`);
      if (p.lock && x.to !== sender) bad(`tokens ${fmt(m.ranges)} are staked; unstake them first`);
      const outside = subtract(m.ranges, outputsOf(p));
      if (outside.length) bad(`the parent action did not give tokens ${fmt(outside)}`);
      for (const s of this.spent.get(m.parent) ?? []) {
        const clash = intersect(s.ranges, m.ranges);
        if (clash.length) this.#conflict(x, s.by, `double spend: ${fmt(clash)} already spent`);
      }
    }

    // ── all good: weave the X into the lattice ──
    this.xs.set(x.z, x);
    this.order.push(x.z);
    for (const m of x.moves) {
      const list = this.spent.get(m.parent) ?? [];
      list.push({ ranges: m.ranges, by: x.z });
      this.spent.set(m.parent, list);
    }
    this.bySeq.set(`${sender}:${x.seq}`, x.z);
    this.heads.set(sender, { seq: x.seq, id: x.z });
    return x.z;
  }

  #conflict(x, existing, msg) {
    if (!this.conflicts.some((c) => c.x.z === x.z)) this.conflicts.push({ x, existing, msg });
    throw new XConflict(msg, existing);
  }

  // Unspent tokens of an address: where exactly they «lie» (in which X).
  unspent(address) {
    const out = [];
    for (const id of this.order) {
      const x = this.xs.get(id);
      if (x.to !== address) continue;
      const rest = subtract(outputsOf(x), this.spentOf(id));
      if (rest.length) out.push({ parent: id, ranges: rest, lock: x.lock ?? null });
    }
    return out;
  }

  balance(address) {
    const all = this.unspent(address).flatMap((u) => u.ranges);
    return { count: count(all), ranges: normalize(all) };
  }

  // A wallet next to the lattice (demo, tests).
  prepare(kp, to, wanted, time = Date.now()) {
    return buildX(kp, { net: this.net, work: this.work, head: this.head(kp.address), unspent: this.unspent(kp.address) }, to, wanted, { time });
  }

  // History of one token from genesis to the current owner: only the X that touched it.
  trace(n) {
    let cur = null;
    for (const id of this.order) {
      const x = this.xs.get(id);
      if (contains(outputsOf(x), n) && !contains(this.spentOf(id), n)) cur = x;
    }
    if (!cur) return null;
    const path = [cur];
    while (!cur.genesis && !cur.mint) {
      const m = cur.moves.find((mv) => contains(mv.ranges, n));
      cur = this.xs.get(m.parent);
      path.push(cur);
    }
    return path.reverse();
  }

  // Checking a token's history WITHOUT the lattice: only the start (genesis or a reward) + the chain of X of this token.
  // This is how the recipient's phone checks a token without downloading the whole network.
  // If the token was born as a reward, we return { mint: {h, i} } — the light client checks it against seal h.
  static verifyTrace(path, n, genesisId, work) {
    try {
      if (!Array.isArray(path) || path.length === 0) bad('empty history');
      const start = path[0];
      let mint = null;
      if (start?.mint) {
        if (!Number.isSafeInteger(start.h) || !Number.isSafeInteger(start.i) || !isRangeList(start.ranges)) bad('damaged reward');
        if (mintId(genesisId, start.h, start.i, start.to, start.ranges) !== start.z) bad('the reward was changed');
        mint = { h: start.h, i: start.i };
      } else {
        checkGenesis(start);
        if (start.z !== genesisId) bad('wrong genesis');
      }
      if (!contains(start.ranges, n)) bad(`${mint ? 'the reward' : 'genesis'} does not contain #${n}`);
      for (let k = 1; k < path.length; k++) {
        const x = path[k];
        let sender;
        try { sender = checkX(x, work); } catch (e) { bad(`step ${k}: ${e.message}`); }
        if (x.net !== genesisId) bad(`step ${k}: action from another network`);
        const m = x.moves.find((mv) => contains(mv.ranges, n));
        if (!m) bad(`step ${k}: the action does not move #${n}`);
        if (m.parent !== path[k - 1].z) bad(`step ${k}: the token's line is broken`);
        if (path[k - 1].to !== sender) bad(`step ${k}: the sender did not own #${n}`);
      }
      return { ok: true, owner: path[path.length - 1].to, hops: path.length - 1, mint };
    } catch (e) {
      return { ok: false, error: e.message };
    }
  }

  // Rebuild the lattice from scratch from a list of X (this is how a new node checks everything).
  static rebuild(genesis, xs, opts) {
    const l = new Lattice(genesis, opts);
    for (let k = 0; k < xs.length; k++) {
      try { l.add(xs[k]); } catch (e) { return { ok: false, error: `X №${k + 1}: ${e.message}` }; }
    }
    return { ok: true, lattice: l };
  }

  toJSON() {
    return {
      genesis: this.genesis,
      work: this.work,
      xs: this.order.slice(1).map((id) => this.xs.get(id)),
      conflicts: this.conflicts.map((c) => ({ x: c.x, existing: c.existing, msg: c.msg })),
    };
  }
}

export { senderOf, outputsOf };
