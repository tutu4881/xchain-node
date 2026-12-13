// xchain · seal consensus: weighted by stake, two-phase (as in Tendermint)
//
// For every height h — rounds r = 0, 1, 2…
//   1. PROPOSE   the round's author (random ∝ stake, the same for everyone) proposes a seal.
//                If it is «locked» on some content — it proposes exactly that.
//   2. pre-vote  a validator checks the content and votes «suits me» — once per round.
//                A locked validator votes only for its own content.
//   3. com-vote  saw > 2/3 pre for a content in the round → votes finally and locks on it.
//                If it later sees > 2/3 pre for another content in a newer round — it re-locks.
//   4. FINAL     > 2/3 com for a content in one round → the seal is final; certificate = these com votes.
//
// Why: preliminary votes can be given again in every round, so the network does not «get stuck»
// when votes split (e.g. an isolated validator voted for its own proposal).
// And locking guarantees that two different seals of one height cannot both become final
// while dishonest ones hold less than 1/3 of the stake.
//
// The validator set changes once per epoch (by seal time, see xnode.epochDue and stake.mjs).
// Without transfers an empty seal («heartbeat») comes out every heartbeatMs, so network time moves.
// Messages:  PROPOSE {seal}  VOTE {vote}  FINAL {seal, votes}  STATUS {h}  SEALGET {from}

import { makeSeal, checkSeal, tooBig, makeVote, checkVote, checkCertificate, proposerFor, quorumWeight, totalWeight, weightOf, sealKey } from './seal.mjs';
import { makeEvidence, makeProposalEvidence } from './evidence.mjs';
import { Budget } from './budget.mjs';
import { readFileSync, existsSync, renameSync, openSync, writeSync, fsyncSync, closeSync, copyFileSync } from 'node:fs';
import { dirname } from 'node:path';

const TICK = 400;
const SEAL_EVERY = 2500;
const ROUND_MS = 5000;
const DAMAGED_PAUSE = 120_000; // a damaged vote journal: no signing at that height for 2 min (24 rounds)
const MAX_SEALGET = 100;
// Messages of the next heights wait here unchecked (their validator set is not known yet): only the next two heights,
// limited by size, in total and per peer. A vote is ~20 KB, a seal ~20–200 KB. Whatever does not fit comes again: votes are repeated every round.
const MAX_LATER = 1000;
const LATER_HEIGHTS = 2;
const LATER_BYTES = 32 * 1048576;
const LATER_PEER_BYTES = 4 * 1048576;
const FUTURE_BYTES = 64 * 1048576; // certificates waiting for their turn (see #onFinal)
const SYNC_TARGET_MS = 60_000;     // a peer's word that the chain is longer holds this long
const LATE_KEEP = 64;           // seals for which late final votes are remembered (for the «signed» view): those whose votes are in memory
// Audit 2026-12 (C-1): rounds further ahead than the next one. A validator may only be a little ahead of us, but one with
// any stake could sign votes and proposals for millions of future rounds: every node kept them all and passed them on,
// so a single validator could run every node out of memory. Now each validator gets this many such messages per height.
// Enough to follow a network that is far ahead (> 1/3 of stake in one round makes us jump there at once).
const MAX_AHEAD = 16;
const MAX_FUTURE_SEALS = 200;   // audit: how many «future» certificates we keep (before — no limit)
const SEALGET_EVERY = 1000;     // audit: SEALGET from one peer — no more than once a second
const SEALGET_REPEAT_MS = 30_000; // the same range to the same peer — at most every 30 s
// What this node spends on serving history to others: XCHAIN_SYNC_PEER_MB (per peer per hour, default 200 — a full sync
// is ~130 MB) and XCHAIN_SYNC_DAY_MB (all peers per day, default 1500).
const SYNC_PEER_BYTES = (Number(process.env.XCHAIN_SYNC_PEER_MB) || 200) * 1048576;
const SYNC_DAY_BYTES = (Number(process.env.XCHAIN_SYNC_DAY_MB) || 1500) * 1048576;

// Journal of signed votes: «at (h, r, kind) I already signed content key». Written to disk BEFORE the vote goes out,
// so even after a restart the node will not sign different content in the same place (= no double-vote penalty).
export class SignJournal {
  constructor(file) {
    this.file = file;
    this.signed = new Map();
    this.damaged = false; // audit M-1: a journal that does not read → a pause before signing again (see #blocked)
    this.blockH = null;
    this.since = Date.now();
    if (file && existsSync(file)) {
      try { this.signed = new Map(JSON.parse(readFileSync(file, 'utf8'))); } catch {
        this.damaged = true;
        try { copyFileSync(file, `${file}.damaged-${Date.now()}`); } catch { /* keep going: the copy is only for people to look at */ }
      }
    }
  }
  // A damaged journal cannot say what was signed before the restart. So at the height we were at, nothing is signed
  // for DAMAGED_PAUSE: by then the network has sealed that height without us or its rounds are far past any round we
  // could have signed before (a new round every ROUND_MS). A full stop instead would halt a network where this
  // validator holds over 1/3 of the stake. The next heights start clean.
  #blocked(h) {
    if (!this.damaged) return false;
    if (this.blockH === null) this.blockH = h;
    return h <= this.blockH && Date.now() - this.since < DAMAGED_PAUSE;
  }
  // true — may sign (and it is already written); false — different content was already signed here.
  claim(h, r, kind, key) {
    if (this.#blocked(h)) return false;
    const k = `${h}|${r}|${kind}`;
    const prev = this.signed.get(k);
    if (prev) return prev === key;
    this.signed.set(k, key);
    this.#save(h);
    return true;
  }
  // Audit 2026-12: the LOCK goes into the journal too, before the final vote that follows it. Before, it lived only in
  // memory: a validator that gave a final vote and restarted (an update, a crash) forgot it and could back other content
  // in a later round of the same height — with enough such restarts two seals of one height could both get > 2/3.
  // Now a restarted validator comes back locked on the same content (and knows the seal, to propose it again).
  setLock(h, r, key, seal) {
    if (this.#blocked(h)) return;
    this.signed.set(`${h}|lock`, JSON.stringify({ r, key, seal }));
    this.#save(h);
  }
  lockAt(h) {
    try { const l = JSON.parse(this.signed.get(`${h}|lock`) ?? 'null'); return l && Number.isSafeInteger(l.r) && typeof l.key === 'string' && l.seal ? l : null; } catch { return null; }
  }
  #save(h) {
    for (const [kk] of this.signed) if (+kk.split('|')[0] < h - 50) this.signed.delete(kk);
    if (this.file) {
      // audit M-1: flushed to disk before the vote goes out (a power cut right after must not lose it)
      const tmp = this.file + '.tmp';
      const fd = openSync(tmp, 'w');
      try { writeSync(fd, JSON.stringify([...this.signed])); fsyncSync(fd); } finally { closeSync(fd); }
      renameSync(tmp, this.file);
      try { const d = openSync(dirname(this.file), 'r'); try { fsyncSync(d); } finally { closeSync(d); } } catch { /* Windows cannot fsync a folder */ }
    }
  }
}

export class Consensus {
  constructor(node, { key, journal = null }) {
    this.node = node;
    this.key = key ?? null;
    // Audit: the journal of signed votes on disk. Without it a validator restarted in the middle of a round
    // could sign another vote of the same round — and get a «double vote» penalty while being honest.
    this.journal = new SignJournal(journal);
    this.later = [];          // messages of the next height — handled after the seal
    this.future = new Map();  // h → { seal, votes, verified } — certificates waiting their turn
    this.refused = new Set();
    this.equivocated = new Set(); // "h|r" where a double-proposal proof was already made
    this.ticks = 0;
    this.late = new Map();    // h → Set(voter): valid final votes that came after the seal (display only)
    this.lastSealGet = new WeakMap();
    this.sealGetFrom = new Map();     // who → { from, at, n }: the last range answered
    this.budget = new Budget(SYNC_PEER_BYTES, SYNC_DAY_BYTES);
    this.#resetHeight();
    node.on('x', () => this.#retry());
  }

  #resetHeight() {
    this.proposals = new Map();  // content key → seal
    this.seenProps = new Set();  // z of proposals already handled
    this.roundProp = new Map();  // r → content key proposed by this round's rightful author
    this.votes = new Map();      // "r|kind" → Map(key → Map(voter → vote))
    this.myPre = new Map();      // r → vote
    this.myCom = new Map();      // r → vote
    this.lock = null;            // { key, r }
    this.proposed = new Set();
    this.refused = new Set();
    this.equivocated = new Set(); // "h|r" where a double-proposal proof was already made
    this.cur = { h: this.node.seals?.length + 1 || 1, r: 0, since: Date.now() };
    // Back locked after a restart (see SignJournal.setLock): the same content, if it still continues our chain.
    const l = this.journal?.lockAt(this.cur.h);
    if (l && sealKey(l.seal) === l.key && l.seal.h === this.cur.h) {
      this.lock = { key: l.key, r: l.r };
      this.proposals.set(l.key, l.seal);
    }
  }

  start() {
    setInterval(() => this.#tick(), TICK).unref();
  }

  vname(pub) {
    return this.node.validatorName(pub);
  }

  get myName() {
    return this.key ? this.vname(this.key.pub) : null;
  }

  get height() {
    return this.node.seals.length + 1;
  }

  #set(h = this.height) {
    return this.node.validatorsFor(h);
  }

  #ctx(h) {
    const validators = this.#set(h);
    return validators ? { net: this.node.net, validators } : null;
  }

  #myWeight(h = this.height) {
    const set = this.#set(h);
    return this.key && set ? weightOf(set, this.key.pub) : 0;
  }

  #weight(r, kind, key) {
    const set = this.#set() ?? [];
    const m = this.votes.get(`${r}|${kind}`)?.get(key);
    return m ? [...m.keys()].reduce((s, p) => s + weightOf(set, p), 0) : 0;
  }

  info() {
    const h = this.height;
    const set = this.#set(h) ?? [];
    const r = this.cur.r;
    const sum = (kind) => [...(this.votes.get(`${r}|${kind}`) ?? new Map())].map(([k]) => ({ key: k.slice(0, 8), weight: this.#weight(r, kind, k) }));
    return {
      validator: this.#myWeight(h) ? this.myName : null,
      myWeight: this.#myWeight(h),
      totalWeight: totalWeight(set),
      quorum: set.length ? quorumWeight(set) : 0,
      height: h,
      round: r,
      proposer: set.length ? this.vname(proposerFor(set, h, r)) : '—',
      locked: this.lock ? { key: this.lock.key.slice(0, 8), r: this.lock.r } : null,
      futureSeals: this.future.size,
      pre: sum('pre'),
      com: sum('com'),
      votes: sum('pre').map((v) => ({ ...v })),
    };
  }

  // Local tests only: submit a vote as if it came from the network.
  injectVote(vote) {
    this.#onVote(vote, null);
  }
  injectProposal(seal) {
    this.#onPropose(seal, null);
  }

  onPeerUp(peer) {
    this.node.p2p.send(peer, { t: 'STATUS', h: this.node.seals.length });
  }

  // Who a peer is for the limits: its place on the internet, or its identity behind a proxy (a new connection is not a
  // new peer). Validators of the current set have their own purse.
  whoIs(peer) { return peer.group ?? peer.id; }
  isVip(peer) { const set = peer.validator ? this.#set() : null; return Boolean(set && weightOf(set, peer.validator)); }

  // May this peer get more from us now; says once a day when the day's budget is over.
  mayServe(peer, fresh = false) {
    const vip = this.isVip(peer);
    if (this.budget.left(this.whoIs(peer), vip, fresh) > 0) return true;
    if (this.budget.dayIsOver(vip)) this.node.log(`history sync budget for today used (${Math.round(SYNC_DAY_BYTES / 1048576)} MB${vip ? ', validators' : ''}): peers catch up tomorrow or from other nodes (XCHAIN_SYNC_DAY_MB)`);
    return false;
  }
  served(peer, bytes) { this.budget.spend(this.whoIs(peer), bytes, this.isVip(peer)); }

  handle(peer, m) {
    switch (m.t) {
      case 'PROPOSE': this.#onPropose(m.seal, peer); return true;
      case 'VOTE': this.#onVote(m.vote, peer); return true;
      case 'FINAL': this.#onFinal(m.seal, m.votes, peer); return true;
      case 'STATUS':
        if (Number.isSafeInteger(m.h) && m.h > this.node.seals.length) {
          this.#behind(m.h);
          this.node.p2p.send(peer, { t: 'SEALGET', from: this.node.seals.length + 1 });
        }
        return true;
      case 'SEALGET': {
        if (!Number.isSafeInteger(m.from) || m.from < 1) { this.node.p2p.strike(peer, 'bad SEALGET'); return true; }
        if (m.from > this.node.seals.length) return true; // nothing to give (and nothing to count)
        if (Date.now() - (this.lastSealGet.get(peer) ?? 0) < SEALGET_EVERY) return true; // audit: otherwise each request — up to 100 seals in reply
        if (this.node.p2p.room && !this.node.p2p.room(peer)) return true; // it has not read the last answer yet
        // A peer that keeps asking for the same seals is stuck (it cannot apply them): answering again only burns
        // bandwidth. A syncing peer moves `from` forward; the same `from` is answered again only after a pause.
        // Each repeat doubles the pause (30 s, 1 min, 2 min … up to 1 h), so a peer stuck for hours costs almost nothing.
        const who = this.whoIs(peer);
        const prev = this.sealGetFrom.get(who);
        const repeat = prev && prev.from === m.from;
        if (repeat && Date.now() - prev.at < Math.min(SEALGET_REPEAT_MS * 2 ** prev.n, 3600_000)) return true;
        this.sealGetFrom.delete(who);
        this.sealGetFrom.set(who, { from: m.from, at: Date.now(), n: repeat ? Math.min(prev.n + 1, 20) : 0 });
        if (this.sealGetFrom.size > 5000) this.sealGetFrom.delete(this.sealGetFrom.keys().next().value);
        this.lastSealGet.set(peer, Date.now());
        // Bandwidth budget for serving history (what a node pays for): per peer per hour and for everyone per day.
        // A full sync from genesis fits in one peer's hour; past the budget the peer simply waits for the next window.
        if (!this.mayServe(peer)) return true;
        const end = Math.min(this.node.seals.length, m.from + MAX_SEALGET - 1);
        // The objects of these seals first: the peer then asks for them in one go, not one by one.
        const ids = [];
        for (let h = m.from; h <= end; h++) for (const id of this.node.seals[h - 1]?.seal?.xs ?? []) ids.push(id);
        for (let k = 0; k < ids.length; k += 2000) this.node.p2p.send(peer, { t: 'INV', ids: ids.slice(k, k + 2000) });
        for (let h = m.from; h <= end; h++) {
          const { seal, votes } = this.node.sealEntry(h - 1);
          if (!votes) break; // a non-archive node: the votes of this seal are gone — let it ask an archive peer
          const msg = { t: 'FINAL', seal, votes };
          this.served(peer, this.node.p2p.send(peer, msg) ?? JSON.stringify(msg).length);
          if (!this.mayServe(peer) || (this.node.p2p.room && !this.node.p2p.room(peer))) break; // the peer asks on from here
        }
        return true;
      }
      default:
        return false;
    }
  }

  // ───────────── timer ─────────────

  #enterRound(r, why) {
    if (r <= this.cur.r) return;
    this.cur.r = r;
    this.cur.since = Date.now();
    const set = this.#set();
    this.node.log(`seal #${this.height}: round ${r} (${why}), proposer ${this.vname(proposerFor(set, this.height, r))}${this.lock ? `, locked on ${this.lock.key.slice(0, 6)}` : ''}`);
    this.#tryPrevote();
  }

  #tick() {
    const node = this.node;
    if (node.outdated) return; // the network is on a newer protocol version — this code does not know its rules
    const h = this.height;
    const set = this.#set(h);
    if (!set) return;
    if (this.cur.h !== h) this.#resetHeight();
    if (++this.ticks % 12 === 0) node.p2p.broadcast({ t: 'STATUS', h: node.seals.length });
    // Seals of our own journal that did not load: wait for peers to bring them, never sign another seal there.
    if (node.holdUntil && h <= node.holdUntil) {
      if (!this.holdLogged) { this.holdLogged = true; node.log(`not signing seal #${h}: my journal already has seals up to #${node.holdUntil} — waiting for them from peers`); }
      return;
    }

    const pending = node.sealCandidates();
    const pulse = node.heartbeatDue();
    const busy = pending.length > 0 || this.proposals.size > 0 || pulse;
    if (!busy) { this.cur.since = Date.now(); return; }
    this.#tryPrevote();

    if (Date.now() - this.cur.since > ROUND_MS) {
      this.#enterRound(this.cur.r + 1, '> 2/3 of stake not gathered');
      // Remind everyone of our votes and proposals — for those who just came back.
      for (const v of [...this.myPre.values(), ...this.myCom.values()]) {
        const s = this.proposals.get(v.seal);
        if (s) node.p2p.broadcast({ t: 'PROPOSE', seal: s });
        node.p2p.broadcast({ t: 'VOTE', vote: v });
      }
    }

    const r = this.cur.r;
    if (!this.key || proposerFor(set, h, r) !== this.key.pub) return;
    const tag = `${h}:${r}`;
    if (this.proposed.has(tag) || Date.now() - node.lastFinalAt < SEAL_EVERY) return;

    // Locked — propose our content; otherwise — the freshest content with > 2/3 pre; otherwise — our own.
    let base = this.lock ? this.proposals.get(this.lock.key) : this.#latestPolka();
    if (base && !this.lock && (node.checkSealContent(base).error || node.votePolicy(base))) base = null;
    let xs = base ? base.xs : pending;
    if (!xs.length && !pulse) return;
    let next = base ? base.next : null;
    let mint = base ? base.mint : null;
    // Time is part of the content: repeating content that was already voted on, we take its time too.
    const time = base ? base.time : Math.max(Date.now(), node.lastSealTime() + 1);
    if (!base) {
      const draft = (list) => {
        const d = node.draftSeal({ h, r, xs: list, v: this.key.pub, time });
        if (tooBig({ xs: list, mint: d.mint })) throw new Error(`${list.length} objects and ${d.mint.outs.length} payouts do not fit into one seal`);
        return d;
      };
      // Audit C-3: if the waiting objects cannot make a valid seal, whatever the reason, the network must not stand still:
      // an empty seal goes out when one is due.
      try { ({ mint, next } = draft(xs)); } catch (e) {
        node.log(`cannot draft a seal: ${e.message}`);
        if (!xs.length || !pulse) return;
        xs = [];
        try { ({ mint, next } = draft(xs)); } catch (e2) { node.log(`cannot draft an empty seal either: ${e2.message}`); return; }
      }
    }
    // The signing journal for proposals too: after a restart in the same round — only the same content
    // (otherwise two different seals of one (h, r) — a double proposal, which is penalised).
    const body = { net: node.net, h, prev: node.lastSealId(), r, xs, next, mint, time };
    this.proposed.add(tag);
    if (!this.journal.claim(h, r, 'prop', sealKey(body))) {
      node.log(`not proposing: in round ${r} of height ${h} I already signed other content (journal)`);
      return;
    }
    const seal = makeSeal(this.key, body);
    node.log(`proposing seal #${h} (round ${r}): ${xs.length ? `${xs.length} objects` : 'empty (heartbeat)'}${next ? ' + next epoch set' : ''}${base ? ' (content already voted for)' : ''}`);
    this.#onPropose(seal, null);
  }

  #latestPolka() {
    let best = null;
    for (const [rk, byKey] of this.votes) {
      const [r, kind] = rk.split('|');
      if (kind !== 'pre') continue;
      for (const k of byKey.keys()) {
        if (this.#weight(+r, 'pre', k) >= quorumWeight(this.#set()) && this.proposals.has(k) && (!best || +r > best.r)) best = { r: +r, key: k };
      }
    }
    return best ? this.proposals.get(best.key) : null;
  }

  #defer(kind, msg, from) {
    if (msg.h > this.height + LATER_HEIGHTS || this.later.length >= MAX_LATER) return;
    const size = from?.frame ?? 0;
    let all = size, mine = size;
    for (const l of this.later) { all += l.size; if (from && l.who === this.whoIs(from)) mine += l.size; }
    if (all > LATER_BYTES || mine > LATER_PEER_BYTES) return;
    this.later.push({ kind, msg, from, size, who: from ? this.whoIs(from) : null });
  }

  // Somebody says the chain goes up to h. Believed for a minute: honest peers repeat it every few seconds.
  #behind(h) {
    if (h >= (this.syncTarget ?? 0)) { this.syncTarget = h; this.syncTargetAt = Date.now(); }
  }

  // ───────────── proposals ─────────────

  #onPropose(seal, from) {
    if (!seal || !Number.isSafeInteger(seal.h)) { if (from) this.node.p2p.strike(from, 'bad seal'); return; }
    if (seal.h < this.height) return;
    if (seal.h > this.height) {
      this.#defer('PROPOSE', seal, from);
      if (from) this.node.p2p.send(from, { t: 'SEALGET', from: this.node.seals.length + 1 });
      return;
    }
    if (this.seenProps.has(seal.z)) return;
    if (seal.r > this.cur.r + 1 && this.#aheadProposals(seal.proposer) >= MAX_AHEAD) return;
    try { checkSeal(seal, this.#ctx(seal.h)); } catch (e) { if (from) this.node.p2p.strike(from, e.message); return; }
    this.seenProps.add(seal.z);
    const key = sealKey(seal);
    if (!this.proposals.has(key)) this.proposals.set(key, seal);
    if (!this.roundProp.has(seal.r)) this.roundProp.set(seal.r, key); // a second proposal of the same round — ignored
    else if (this.roundProp.get(seal.r) !== key) {
      // The round's author signed a second, different seal — this is proof of a double proposal.
      const first = this.proposals.get(this.roundProp.get(seal.r));
      const tag = `${seal.h}|${seal.r}`;
      if (first && first.proposer === seal.proposer && !this.equivocated.has(tag)) {
        this.equivocated.add(tag);
        this.node.log(`${this.vname(seal.proposer)} proposed two different seals #${seal.h} in round ${seal.r}: building evidence`);
        this.node.receive(makeProposalEvidence(this.node.net, first, seal), null, 'consensus');
      }
    }
    this.node.p2p.broadcast({ t: 'PROPOSE', seal }, from);
    // Audit: before, a node «jumped» straight to the proposal's round. An attacking validator proposed a seal
    // for round 500 — and everyone due to propose in rounds 0–499 counted as «missed their turn» and was paused.
    // Now we move to a newer round only by our own timer or when > 1/3 of the stake is already there (votes).
    this.#tryPrevote();
    this.#checkRound(seal.r, key);
  }

  #tryPrevote() {
    const node = this.node;
    const r = this.cur.r;
    if (!this.#myWeight() || this.myPre.has(r)) return;
    const key = this.roundProp.get(r);
    if (!key) return;
    if (this.lock && this.lock.key !== key) return; // locked on other content
    const seal = this.proposals.get(key);
    if (seal.prev !== node.lastSealId()) return;
    const res = node.checkSealContent(seal);
    if (res.missing) { node.requestX(res.missing); return; }
    if (res.error) {
      if (!this.refused.has(key)) { this.refused.add(key); node.log(`✗ not supporting seal #${seal.h} from ${this.vname(seal.proposer)}: ${res.error}`); }
      return;
    }
    const policy = node.votePolicy(seal, { locked: this.lock?.key === key });
    if (policy) {
      if (!this.refused.has(key)) { this.refused.add(key); node.log(`not voting for seal #${seal.h} yet: ${policy}`); }
      return;
    }
    const vote = this.#sign(seal.h, r, 'pre', key);
    if (!vote) return;
    this.myPre.set(r, vote);
    this.#onVote(vote, null);
  }

  // Sign a vote only if no OTHER content was signed at this (h, r, kind) yet. Written to disk BEFORE it goes out.
  #sign(h, r, kind, key) {
    if (!this.journal.claim(h, r, kind, key)) {
      this.node.log(`not signing: in the ${kind} vote of height ${h}, round ${r} I already signed other content (journal)`);
      return null;
    }
    return makeVote(this.key, { net: this.node.net, h, r, kind, key });
  }

  // ───────────── votes ─────────────

  #onVote(vote, from) {
    if (!vote || !Number.isSafeInteger(vote.h)) { if (from) this.node.p2p.strike(from, 'bad vote'); return; }
    if (vote.h < this.height) { this.#onLateVote(vote, from); return; }
    if (vote.h > this.height) { this.#defer('VOTE', vote, from); return; }
    if (Number.isSafeInteger(vote.r) && vote.r > this.cur.r + 1 && this.#aheadVotes(vote.voter) >= MAX_AHEAD) return; // C-1, before the signature check
    try { checkVote(vote, this.#ctx(vote.h)); } catch (e) { if (from) this.node.p2p.strike(from, e.message); return; }
    const rk = `${vote.r}|${vote.kind}`;
    const byKey = this.votes.get(rk) ?? new Map();
    this.votes.set(rk, byKey);
    for (const [k, m] of byKey) {
      if (m.has(vote.voter)) {
        if (k !== vote.seal) {
          // Two signed votes for different things in one round — this is proof. Hand it to the network.
          this.node.log(`${this.vname(vote.voter)} votes a second time (${vote.kind}, round ${vote.r}) for other content: building evidence`);
          this.node.receive(makeEvidence(this.node.net, m.get(vote.voter), vote), null, 'consensus');
        }
        return;
      }
    }
    const m = byKey.get(vote.seal) ?? new Map();
    byKey.set(vote.seal, m);
    m.set(vote.voter, vote);
    this.node.p2p.broadcast({ t: 'VOTE', vote }, from);

    // Someone is already in a newer round with weight > 1/3 — catch up.
    if (vote.r > this.cur.r) {
      const set = this.#set();
      const voters = new Set();
      for (const [key2, byK] of this.votes) if (+key2.split('|')[0] === vote.r) for (const mm of byK.values()) for (const p of mm.keys()) voters.add(p);
      const w = [...voters].reduce((s, p) => s + weightOf(set, p), 0);
      if (3 * w > totalWeight(set)) this.#enterRound(vote.r, 'over 1/3 of stake is already there');
    }
    this.#checkRound(vote.r, vote.seal);
  }

  // Messages of rounds after the next one that are already kept from this signer (C-1).
  #aheadVotes(voter) {
    let n = 0;
    for (const [rk, byKey] of this.votes) {
      if (+rk.split('|')[0] <= this.cur.r + 1) continue;
      for (const m of byKey.values()) if (m.has(voter)) n++;
    }
    return n;
  }

  #aheadProposals(proposer) {
    let n = 0;
    for (const p of this.proposals.values()) if (p.proposer === proposer && p.r > this.cur.r + 1) n++;
    return n;
  }

  // A final vote that came after the seal was already sealed. A certificate keeps only the votes up to the quorum,
  // so a validator that answers a moment later is never in it. For display only («who signed»): kept in memory for
  // the last LATE_KEEP seals, never relayed, never part of a certificate, no effect on consensus.
  // Audit 2026-12: only seals whose votes are still in memory — before, any peer could make the node read a seal from
  // disk with each message — and a vote with a bad signature counts against the peer that sent it.
  #onLateVote(vote, from) {
    if (vote.kind !== 'com' || vote.h < this.height - LATE_KEEP || vote.h > this.node.seals.length) return;
    const seen = this.late.get(vote.h);
    if (seen?.has(vote.voter)) return;
    const e = this.node.seals[vote.h - 1];
    if (!e?.votes || vote.seal !== sealKey(e.seal) || e.votes.some((v) => v.voter === vote.voter)) return;
    const ctx = this.#ctx(vote.h);
    if (!ctx) return;
    try { checkVote(vote, ctx); } catch (err) { if (from) this.node.p2p.strike(from, err.message); return; }
    if (seen) seen.add(vote.voter); else this.late.set(vote.h, new Set([vote.voter]));
    for (const h of this.late.keys()) if (h < this.height - LATE_KEEP) this.late.delete(h); else break;
  }

  // Validators whose valid final vote for seal h arrived after the quorum (see #onLateVote).
  lateVoters(h) {
    return [...(this.late.get(h) ?? [])];
  }

  // After each new vote/proposal: is there > 2/3 pre (lock, vote com) or > 2/3 com (seal).
  #checkRound(r, key) {
    const set = this.#set();
    if (!set) return;
    const q = quorumWeight(set);
    // Incident 2026-11-30: peers echo our own old votes from a branch we left; they are validly signed and can reach
    // the quorum. Lock or commit only on a known proposal that continues OUR chain.
    const prop = this.proposals.get(key);
    if (prop && prop.prev !== this.node.lastSealId()) return;
    if (this.#weight(r, 'pre', key) >= q) {
      if (!prop) return;
      if (!this.lock || r > this.lock.r) {
        if (this.lock && this.lock.key !== key) this.node.log(`relocking: > 2/3 of stake backed other content in round ${r}`);
        this.lock = { key, r };
        this.journal.setLock(this.height, r, key, prop);
      }
      if (this.#myWeight() && r === this.cur.r && !this.myCom.has(r) && this.proposals.has(key)) {
        const vote = this.#sign(this.height, r, 'com', key);
        if (!vote) return;
        this.myCom.set(r, vote);
        this.node.log(`final vote (weight ${this.#myWeight()}) for seal #${this.height}, round ${r}`);
        this.#onVote(vote, null);
        return;
      }
    }
    if (this.#weight(r, 'com', key) >= q) {
      const seal = this.proposals.get(key);
      if (!seal) return;
      const votes = [...this.votes.get(`${r}|com`).get(key).values()];
      this.future.set(this.height, { seal, votes, verified: true });
      this.#drain();
    }
  }

  // ───────────── certificates ─────────────

  #onFinal(seal, votes, from) {
    if (!seal || !Number.isSafeInteger(seal.h)) { if (from) this.node.p2p.strike(from, 'bad seal'); return; }
    const have = this.node.seals.length;
    if (seal.h <= have) return;
    this.#behind(seal.h);
    const ctx = this.#ctx(seal.h);
    if (ctx) {
      try { checkSeal(seal, ctx); checkCertificate(seal, votes, ctx); } catch (e) { if (from) this.node.p2p.strike(from, e.message); return; }
    }
    // Audit: only the near future and no more than MAX_FUTURE_SEALS (before, foreign «seals of height 10^9» piled up without limit).
    if (seal.h > have + MAX_SEALGET || (this.future.size >= MAX_FUTURE_SEALS && !this.future.has(seal.h))) {
      if (from) this.node.p2p.send(from, { t: 'SEALGET', from: have + 1 });
      return;
    }
    // Without a context (a height after the next one) the seal is not checked yet: limited by size.
    const size = ctx ? 0 : from?.frame ?? 0;
    if (size && size + [...this.future.values()].reduce((t, f) => t + (f.size ?? 0), 0) > FUTURE_BYTES) return;
    if (!this.future.has(seal.h)) this.future.set(seal.h, { seal, votes, verified: Boolean(ctx), size, from });
    if (seal.h > have + 1 && from) this.node.p2p.send(from, { t: 'SEALGET', from: have + 1 });
    this.#drain();
  }

  #drain() {
    const node = this.node;
    for (;;) {
      if (node.outdated) return;
      const h = node.seals.length + 1;
      const f = this.future.get(h);
      if (!f) return this.#pull();
      if (!f.verified) {
        try {
          const ctx = this.#ctx(h);
          checkSeal(f.seal, ctx);
          checkCertificate(f.seal, f.votes, ctx);
          f.verified = true;
        } catch (e) {
          // whoever sent it answers for it, and the real one is asked for at once
          node.log(`certificate of seal #${h} is not valid: ${e.message}`);
          this.future.delete(h);
          if (f.from) { for (const [k, q] of this.future) if (q.from === f.from && !q.verified) this.future.delete(k); node.p2p.strike(f.from, 'bad certificate'); }
          this.lastPull = 0;
          return this.#pull();
        }
      }
      if (f.seal.prev !== node.lastSealId()) {
        node.log(`seal #${h} does not continue my chain of seals: skipping`);
        this.future.delete(h);
        return;
      }
      const res = node.checkSealContent(f.seal);
      if (res.missing) { node.requestX(res.missing); return; }
      if (res.error) {
        node.log(`seal #${h} has > 2/3 of stake but does not fit my ledger: ${res.error}`);
        this.future.delete(h);
        return;
      }
      this.future.delete(h);
      node.finalize(f.seal, f.votes);
      // A fresh seal goes on to peers; old ones (catching up on history) are not broadcast — peers already have them.
      if (Date.now() - f.seal.time < 60_000) node.p2p.broadcast({ t: 'FINAL', seal: f.seal, votes: f.votes });
      this.#resetHeight();
      this.#replayLater();
    }
  }

  // Catching up: while behind the known height — ask for the next batch from different peers in turn.
  #pull() {
    const node = this.node;
    if (!this.syncTarget || node.seals.length >= this.syncTarget) return;
    if (Date.now() - this.syncTargetAt > SYNC_TARGET_MS) { this.syncTarget = 0; return; } // nobody repeats it: it was not true
    if (Date.now() - (this.lastPull ?? 0) < 250) return;
    const peers = [...node.p2p.peers.values()];
    if (!peers.length) return;
    this.lastPull = Date.now();
    this.pullTurn = ((this.pullTurn ?? 0) + 1) % peers.length;
    node.p2p.send(peers[this.pullTurn], { t: 'SEALGET', from: node.seals.length + 1 });
  }

  pullTick() { this.#drain(); } // what waits first (an object may have been refused while the node was busy), then ask on

  #replayLater() {
    const h = this.height;
    const now = this.later.filter((l) => (l.msg?.h ?? 0) === h);
    this.later = this.later.filter((l) => (l.msg?.h ?? 0) > h);
    for (const l of now) {
      const from = l.from && !l.from.dropped ? l.from : null;
      if (l.kind === 'PROPOSE') this.#onPropose(l.msg, from);
      else this.#onVote(l.msg, from);
    }
  }

  #retry() {
    this.#drain();
    this.#tryPrevote();
    for (const rk of this.votes.keys()) {
      const r = +rk.split('|')[0];
      for (const k of this.votes.get(rk).keys()) this.#checkRound(r, k);
    }
  }
}
