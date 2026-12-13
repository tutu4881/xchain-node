// xchain · node: lattice + network + seals + undo
//
// The node has two lattices:
//   final   — only X under seals. They can no longer be undone and are the same in all nodes.
//   lattice — the working one: final + X not sealed yet (conflicts here are settled «first come»).
// After every seal or undo the working lattice is rebuilt on top of final.
//
// Undo window: an X with hold > 0 is not sealed until time + hold has passed.
// Before that the sender may send an undo (↩). The undo goes into a seal too.
//
// Statuses:  final · accepted · conflict · blocked · rejected · cancelled · orphan
// Events:    'log' (text)   'x' (id) — a new object appeared in the pool   'final' (seal)

import { EventEmitter } from 'node:events';
import { readFileSync, writeFileSync, existsSync, mkdirSync, renameSync, statSync } from 'node:fs';
import { dirname } from 'node:path';
import { Store } from './store.mjs';
import { Lattice } from './lattice.mjs';
import { P2P } from './p2p.mjs';
import { Consensus } from './consensus.mjs';
import { outputsOf, senderOf, bad, makeMint, workHash, zeroBits } from './x.mjs';
import { isUndo, checkUndo } from './undo.mjs';
import { isEvidence, checkEvidence, offenderOf, evidenceHeight } from './evidence.mjs';
import { isProfile, checkProfile } from './profile.mjs';
import { CAPS_VERSION } from './caps.mjs';
import { isGuard, isRecover, isRCancel, isGuardKind, checkGuard, checkRecover, checkRCancel } from './guard.mjs';
import { nickRules, nickHash, xWork } from './nick.mjs';
import { checkSeal, checkCertificate, checkGenesisValidators, genesisSet, sealKey, sealBodyOk, proposerFor, MAX_REWARD_LINES, MAX_DUE_LINES } from './seal.mjs';
import { stakesOf, nextSet, rewardOuts, topTokens, unbondingFrom } from './stake.mjs';
import { rulesOf, rewardFor, xpc, fmtDuration, PROTOCOL_VERSION, MAIN, MISS_VERSION, STALL_ROUNDS } from './params.mjs';
import { isProposal, isBallot, isGovKind, checkProposal, checkBallot, tally, verdict, CHANGEABLE } from './gov.mjs';
import { hash, canon, isHash, isPub, addressOf } from './crypto.mjs';
import { isRankOp, checkRankOp, applyRank, emptyRanks, copyRanks, describeRankOp, accessOf, titleOf, RANK_NAMES, RANK_ROMAN, LEVELS } from './ranks.mjs';
import { fmt, subtract, count } from './ranges.mjs';
import { isEscrow, checkEscrowOp, applyEscrow, emptyEscrows, copyEscrows, heldOf, burnerOf, expireLocks, LOCK_VERSION } from './escrow.mjs';
import { isTokenOp, checkTokenOp, applyToken, emptyTokens, copyTokens, balanceOf, offersOf, lockedInOffers, curvesOf, lpcfgOf, lockedInLaunch, relaysOf, splitsOf, lockedInSplits, expireSplits, expireOffers, OFFER_EXPIRY_VERSION, padIdOf } from './tokens.mjs';
import { quoteBuy, quoteSell, quoteSwap, priceOf, MAX_FEE_BPS, CURVE_TOKENS } from './launch.mjs';
import { capsOf } from './caps.mjs';
import { isRandOp, checkRandOp, applyRand, emptyRands } from './rand.mjs';
import { SNAP_EVERY, writeSnapshot, readSnapshot, restoreState, finalIdsOf, stateDigest } from './snapshot.mjs';

const MAX_ORPHANS = 500;
// Audit 2026-12 (C-3): payouts of deals and of token actions a proposer takes into one seal (each kind), so a seal of
// ours stays well inside the mint limit (src/seal.mjs). The rest wait for the next seal, a few seconds later.
const PAYOUTS_PER_KIND = 10;
const MAX_RAND_WAITING = 300;   // audit 2026-12 (C-2): randomness records waiting for a seal at once
const ORPHAN_TTL = 5 * 60_000;
const MAX_IDS = 2000;
// Objects a peer asked for go out one by one, while it reads them.
const MAX_WANTS = 10_000;
const MAX_ASKED = 50_000;       // objects seals need and we wait for
const FRESH_SEALS = 200;        // objects of the latest seals: peers may lack them, so they are offered to a new peer
export const SKEW = 2000;         // allowance for clock differences and network delay
const MAX_FUTURE = 10_000;
export const MAX_PAST = 10 * 60_000; // a new seal's time is no older than 10 min (an author cannot «slow down» the network clock)
const GOV_TTL = 10 * 60_000;      // proposals and votes older than 10 min are not taken

export class XNode extends EventEmitter {
  constructor({ id, port, config, bootstrap = [], file = null, nameOf = (a) => a.slice(0, 9) + '…', validatorKey = null, validatorName = null, p2pHost = '127.0.0.1', announce = null, api = null, keepVotes = null, snapshots = true }) {
    super();
    checkGenesisValidators(config.validators);
    this.id = id;
    this.file = file;
    this.nameOf = nameOf;
    this.config = config;
    this.net = config.genesis.z;
    this.rules = rulesOf(config);               // all network numbers — src/params.mjs
    this.feeAddress = this.rules.feeAddress ?? config.genesis.to; // network wallet: nick fees and the sales fee
    this.epochEnds = [];                        // heights of seals that closed an epoch (they carry the next set)
    this.epochStart = config.genesis.time;      // time of the seal the current epoch started with
    this.vcomm = new Map([[0, new Map()]]);     // epoch → (validator key → commission %), fixed at the start of the epoch
    this.finalMinted = 0;                       // how many units were already minted as rewards
    this.finalFees = 0;                         // how many units the network wallet got from the sales fee
    this.finalNickFees = 0;                     // how much was paid for new nicks (also to the network wallet)
    this.rate = new Map();                      // address → times of the last X (transfers-per-second limit)
    this.arrivals = [];                         // times of all X that came in (for automatic work difficulty)
    this.finalJailed = new Map();               // key → until when it is excluded for a double vote
    this.finalGuards = new Map();               // address → { cur: protection settings in force, pending: { g, at } | null }
    this.finalRecovers = new Map();             // address → { r: guardians' request, at: when it runs }
    this.finalOut = new Map();                  // address with a limit → [{ t, n }] transfers to others over the last day
    this.finalGuardIds = new Set();             // ids of guard / recover / rcancel under a seal
    this.finalProposals = new Map();            // proposal z → { p, by, endsAt, votes: Map(address → choice), status, result, activateAt }
    this.finalGovIds = new Set();               // ids of proposals and votes under a seal
    this.netVersion = 1;                        // the network's protocol version (changed by a vote)
    this.outdated = false;                      // the network moved to a version newer than this code
    this.finalEvidence = new Set();             // ids of evidence under a seal
    this.finalProfiles = new Map();             // address → profile in force (under a seal)
    this.finalNicks = new Map();                // nick → address
    this.finalNickOf = new Map();               // address → nick
    this.finalProfileIds = new Set();
    this.finalRanks = emptyRanks();             // services and ranks under a seal (src/ranks.mjs)
    this.finalRankIds = new Set();
    this.finalEscrows = emptyEscrows();         // escrow deals (src/escrow.mjs): id → deal
    this.finalEscrowIds = new Set();
    this.finalReissued = 0;                     // how many units seals re-minted (recoveries + escrow payouts)
    this.finalTokens = emptyTokens();           // service tokens (src/tokens.mjs): { tokens, balances }
    this.finalTokenIds = new Set();
    this.finalRands = emptyRands();             // fair randomness (src/rand.mjs): id → record
    this.finalRandIds = new Set();
    this.imperator = config.imperator ?? null;  // the IMPERATOR address (from the network config)
    this.nickRules = nickRules(config);        // reserved nicks, work for a short nick, limit per seal
    this.genesisSet = genesisSet(config);
    this.vsets = new Map([[0, this.genesisSet]]); // epoch → set [{pub, weight}]
    const gnames = new Map(config.validators.map((v) => [v.pub, v.name]));
    // An outside validator is shown by the name in the sealed profile of its validator key (set with
    // `cli.mjs profile node1 --name "…"`), always with the key prefix, so a name can never pass for another validator.
    const profileName = (pub) => {
      const n = this.finalProfiles?.get(addressOf(pub))?.name?.trim();
      return n ? `${n.slice(0, 32)} · ${pub.slice(0, 6)}` : null;
    };
    this.validatorName = (pub) => validatorName?.(pub) ?? gnames.get(pub) ?? profileName(pub) ?? `v:${pub.slice(0, 6)}`;
    this.final = new Lattice(config.genesis, { work: config.work });
    this.finalCancelled = new Set(); // ids of X whose undo is under a seal
    this.finalUndos = new Set();     // ids of undos under a seal
    this.lattice = this.final.clone();
    this.pool = new Map();           // id → X or ↩: everything with a valid signature and work, in order of arrival
    this.firstSeen = new Map();      // id → when this node first saw the object
    this.undoByTarget = new Map();   // X id → its undo
    this.dead = new Map();           // id → 'cancelled' | 'rejected'
    this.blocked = new Set();
    this.orphans = new Map();        // id → { x, from, waiting:Set, t }
    this.seals = [];                 // [{ seal, votes }]
    this.sealOf = new Map();         // id → seal index in this.seals
    this.lastFinalAt = 0;
    this.asked = new Map();
    this.invited = new Map();        // id → when we asked a peer for an object it offered (INV)
    this.events = [];
    this.loading = false;
    this.store = file ? new Store(file) : null; // append-only journals (src/store.mjs)
    this.sealPos = [];               // i → where the seal lies in the journal
    this.keepVotes = 64;             // votes of only the latest seals — in memory, the rest on disk
    // Memory (December 2026): a seal is ~20 KB, almost all of it the author's hybrid key (twice: proposer and mint.v)
    // and its signature u. Older seals keep in memory one shared copy of each validator key and no u — sealEntry()
    // reads the whole seal from the journal when it is served. 24 000 seals: ~500 MB → ~30 MB.
    this.keyCopies = new Map();
    // Archive: null — the node keeps the votes of all seals (it can give any history and proof for a light client).
    // A number N — votes of only the last N seals and of epoch-change seals; older ones are dropped from disk (compact).
    this.keepRecentVotes = Number.isSafeInteger(keepVotes) && keepVotes >= 64 ? keepVotes : null;
    this.snapshots = Boolean(snapshots && file);
    this.lastSnapAt = 0;             // height of the last checkpoint

    this.p2p = new P2P({ id, port, netId: this.net, bootstrap, host: p2pHost, announce, api, identityFile: file ? file.replace(/\.json$/, '') + '.p2p.json' : null });
    this.consensus = new Consensus(this, { key: validatorKey, journal: file ? file.replace(/\.json$/, '') + '.signed.json' : null });
    this.p2p.on('log', (m) => this.log(m));
    this.p2p.on('peer:up', (p) => { this.#onPeerUp(p); this.consensus.onPeerUp(p); });
    if (validatorKey) this.p2p.bindValidator(validatorKey); // peers will know this node is this very validator
    this.p2p.on('peer:validator', (p) => this.log(`${p.name ?? p.id} proved by signature: validator ${this.validatorName(p.validator)}`));
    this.p2p.on('peer:down', (p, why) => this.log(`${p.name ?? p.id} disconnected${why ? ` (${why})` : ''}`));
    this.p2p.on('msg', (p, m) => { if (!this.consensus.handle(p, m)) this.#onMessage(p, m); });
    this.p2p.on('room', (p) => this.#give(p));
    this.p2p.trusted = (pub) => Boolean(this.validatorsFor(this.seals.length + 1)?.some((v) => v.pub === pub));
    this.#load();
    setInterval(() => this.#expireOrphans(), 10_000).unref();
    setInterval(() => this.#prune(), 60_000).unref();
    setInterval(() => this.consensus.pullTick(), 1000).unref(); // catch up on history if behind
  }

  // ───────────── epochs and the validator set ─────────────

  // Epoch = how many seals «closed an epoch» before height h. An epoch is closed by the first seal
  // whose time ≥ epoch start + epochMs (the seal time is part of the content that is voted on).
  epochOf(h) {
    let e = 0;
    while (e < this.epochEnds.length && this.epochEnds[e] < h) e++;
    return e;
  }

  // The set that seals height h. For heights beyond the next one — unknown yet (the epoch may change).
  validatorsFor(h) {
    if (h > this.seals.length + 1) return null;
    return this.vsets.get(this.epochOf(h)) ?? null;
  }

  lastSealTime() {
    return this.seals.length ? this.seals[this.seals.length - 1].seal.time : this.config.genesis.time;
  }

  // Is it time to close the epoch (by the seal clock t).
  epochDue(t) {
    return t >= this.epochStart + this.rules.epochMs;
  }

  // An empty seal: no transfers for a minute, or time to close the epoch.
  heartbeatDue(now = Date.now()) {
    return now - Math.max(this.lastFinalAt, this.lastSealTime()) >= this.rules.heartbeatMs || this.epochDue(now);
  }

  // Validator commission in epoch e (chosen by the validator in its profile, applies from the next epoch).
  commissionFor(pub, e) {
    return this.vcomm.get(e)?.get(pub) ?? this.rules.defaultCommission;
  }

  // Protection settings of an address in force at time t (a delayed change takes effect in its time).
  guardOf(address, t = Date.now(), guards = this.finalGuards) {
    const e = guards.get(address);
    if (!e) return null;
    return e.pending && e.pending.at <= t ? e.pending.g : e.cur;
  }

  // How much an address transferred to others in the day before t (under seals only).
  sentWithin(address, t, out = this.finalOut) {
    return (out.get(address) ?? []).filter((r) => r.t > t - this.rules.limitWindowMs).reduce((s, r) => s + r.n, 0);
  }

  // Is a second signature needed and is it there. extra — already transferred in this same seal.
  limitProblem(x, t, guards = this.finalGuards, out = this.finalOut, extra = 0) {
    const sender = senderOf(x);
    if (!sender || x.to === sender) return null; // to oneself (stake, unlocking) — no limit
    const g = this.guardOf(sender, t, guards);
    if (!g || g.limit === null) return null;
    const n = count(outputsOf(x));
    const used = this.sentWithin(sender, t, out) + extra;
    if (used + n <= g.limit) return null;
    if (x.co && g.guardians.includes(addressOf(x.co.by))) return null;
    return `over the daily limit (${xpc(used)} + ${xpc(n)} > ${xpc(g.limit)}): a guardian's second signature is needed`;
  }

  guardView(address) {
    const e = this.finalGuards.get(address);
    const rec = this.finalRecovers.get(address);
    const now = Date.now();
    const show = (g) => g && { n: g.n, guardians: g.guardians.map((a) => ({ address: a, name: this.nameOf(a) })), threshold: g.threshold, limit: g.limit };
    return {
      address,
      guard: show(this.guardOf(address, now)),
      pending: e?.pending && e.pending.at > now ? { ...show(e.pending.g), at: e.pending.at } : null,
      sentToday: this.sentWithin(address, now),
      recovery: rec ? { z: rec.r.z, to: rec.r.to, toName: this.nameOf(rec.r.to), at: rec.at, by: rec.by.map((a) => this.nameOf(a)) } : null,
      guarding: [...this.finalGuards].filter(([a]) => this.guardOf(a, now)?.guardians.includes(address)).map(([a]) => ({ address: a, name: this.nameOf(a) })),
    };
  }

  // ───────────── automatic work difficulty ─────────────
  // This is node POLICY (not a seal rule): a seal requires only the base work (config.work bits),
  // but a node under load does not take or forward X with less work than needed now.
  // Load — how many X (including rejected ones) the node saw over the last 10 s, and how many wait for a seal.

  extraAt(t, backlog = this.pendingIds(10_000).length) {
    const R = this.rules;
    const rate = this.arrivals.filter((a) => a > t - 10_000 && a <= t).length / 10;
    let extra = R.workSteps.filter((s) => rate > s).length;
    if (backlog > R.workBacklog) extra = Math.max(extra, 2);
    return Math.min(extra, R.workMaxExtra);
  }

  // How many work bits the node accepts now. No allowance: otherwise a spammer would get «free» seconds at the start of every burst.
  // A wallet that was too slow gets need in the reply and computes again.
  requiredBits(now = Date.now()) {
    return this.config.work + this.extraAt(now);
  }

  workInfo() {
    const now = Date.now();
    const backlog = this.pendingIds(10_000).length;
    const extra = this.extraAt(now, backlog);
    return {
      base: this.config.work,
      extra,
      bits: this.config.work + extra,            // how much the wallet should compute now
      accept: this.requiredBits(now),            // how much the node will accept (with allowance)
      max: this.config.work + this.rules.workMaxExtra,
      rate: this.arrivals.filter((a) => a > now - 10_000).length / 10,
      backlog,
    };
  }

  // At which height / at what time an X (or a reward) went under a seal.
  sealedAt(id) {
    const i = this.sealOf.get(id);
    return i === undefined ? null : this.seals[i].seal.h;
  }

  sealTimeOf(id) {
    const i = this.sealOf.get(id);
    return i === undefined ? null : this.seals[i].seal.time;
  }

  isJailed(pub, t = Date.now(), jailed = this.finalJailed) {
    return (jailed.get(pub) ?? 0) > t;
  }

  // Turns to propose for seal (h, r): authors of rounds 0..r. A miss — an author of round k < r that was not rewarded.
  // The rule of the network's version when the epoch's last seal is applied holds for that whole epoch (the same on
  // every node: netVersion is part of the sealed state).
  #turnsOf(seal, set, st) {
    if (this.netVersion >= MISS_VERSION) {
      if (seal.r >= STALL_ROUNDS) return; // the network was waiting: no turns, no misses
      const turn = new Set(), miss = new Set();
      for (let k = 0; k <= seal.r; k++) {
        const p = proposerFor(set, seal.h, k);
        const e = st.get(p) ?? { turns: 0, misses: 0 };
        if (!turn.has(p)) { turn.add(p); e.turns++; }
        if (k < seal.r && p !== seal.mint.v && !miss.has(p)) { miss.add(p); e.misses++; }
        st.set(p, e);
      }
      return;
    }
    for (let k = 0; k <= Math.min(seal.r, 1000); k++) {
      const p = proposerFor(set, seal.h, k);
      const e = st.get(p) ?? { turns: 0, misses: 0 };
      e.turns++;
      if (k < seal.r && p !== seal.mint.v) e.misses++;
      st.set(p, e);
    }
  }

  // Turns and misses for the epoch that height h belongs to (final seals only + optionally one more).
  missesInEpoch(h, extra = null) {
    const e = this.epochOf(h);
    const set = this.vsets.get(e);
    const st = new Map();
    if (!set) return st;
    const seals = this.seals.map((s) => s.seal).filter((s) => this.epochOf(s.h) === e);
    if (extra) seals.push(extra);
    for (const s of seals) this.#turnsOf(s, set, st);
    return st;
  }

  // Whoever missed > missPct % of their turns skips the next epoch.
  benchedOf(st) {
    return [...st].filter(([, e]) => e.misses > 0 && e.misses * 100 > this.rules.missPct * e.turns).map(([p]) => p);
  }

  // How many units each address got from rewards (from final seals; without the sales fee).
  // How many addresses hold at least one token under a seal (for public counters). Counted once per seal.
  holders() {
    if (this.holdersAt?.h === this.seals.length) return this.holdersAt.n;
    const L = this.final, who = new Set();
    for (const id of L.order) {
      const x = L.xs.get(id);
      if (x?.to && !who.has(x.to) && subtract(outputsOf(x), L.spentOf(id)).length) who.add(x.to);
    }
    this.holdersAt = { h: this.seals.length, n: who.size };
    return who.size;
  }

  rewardsByAddress() {
    const m = new Map();
    for (const { seal } of this.seals) {
      for (const o of seal.mint.outs.slice(0, seal.mint.outs.length - (seal.mint.fee ? 1 : 0) - seal.mint.rec)) m.set(o.to, (m.get(o.to) ?? 0) + count(o.ranges));
    }
    return m;
  }

  // The stake table now (from the final lattice) and the set it would make.
  stakeInfo() {
    const stakes = stakesOf(this.final);
    const h = this.seals.length + 1;
    const set = this.validatorsFor(h) ?? [];
    const st = this.missesInEpoch(h);
    const now = Date.now();
    const benched = this.benchedOf(st);
    const jailedNow = [...this.finalJailed].filter(([p]) => this.isJailed(p, now)).map(([p]) => p);
    const exclude = new Set([...jailedNow, ...benched]);
    const rewards = this.rewardsByAddress();
    const e = this.epochOf(h);
    const R = this.rules;
    const burned = this.final.burned.reduce((s, b) => s + count(b.ranges), 0);
    return {
      epoch: e,
      epochMs: R.epochMs,
      epochLeftMs: Math.max(0, this.epochStart + R.epochMs - now),
      minStake: R.minStake,
      rules: {
        epoch: fmtDuration(R.epochMs), unbond: fmtDuration(R.unbondMs), jail: fmtDuration(R.jailMs), slashPct: R.slashPct,
        minStake: R.minStake, minDelegation: R.minDelegation, maxCommission: R.maxCommission, defaultCommission: R.defaultCommission,
        capPct: R.capPct, capFrom: R.capFrom, missPct: R.missPct, nickFee: R.nickFee, nickSalePermille: R.nickSalePermille,
      },
      set: set.map((v) => {
        const s = st.get(v.pub) ?? { turns: 0, misses: 0 };
        return { name: this.validatorName(v.pub), pub: v.pub, weight: v.weight, turns: s.turns, misses: s.misses, commission: this.commissionFor(v.pub, e) };
      }),
      preview: nextSet(this.final, { minStake: R.minStake, fallback: set, exclude, capPct: R.capPct, capFrom: R.capFrom }).map((v) => ({ name: this.validatorName(v.pub), weight: v.weight })),
      jailed: jailedNow.map((p) => ({ name: this.validatorName(p), until: this.finalJailed.get(p) })),
      benched: benched.filter((p) => !jailedNow.includes(p)).map((p) => ({ name: this.validatorName(p), ...st.get(p) })),
      supply: {
        // Burned by penalties and temporarily «in escrow»; re-minted (recoveries, escrow payouts) — back in circulation.
        circulating: count(this.final.genesis.ranges) + this.finalMinted + this.finalFees + this.finalReissued - burned,
        inEscrow: heldOf(this.finalEscrows),
        inSwaps: lockedInOffers(this.finalTokens),
        inLaunch: lockedInLaunch(this.finalTokens),        // XPC on launchpad curves and in pools
        inSplits: lockedInSplits(this.finalTokens),        // XPC paid into open shared payments
        inDeposits: this.depositsLocked(),                 // refundable deposits of tokens, launchpads, relays
        minted: this.finalMinted,
        burned,
        fees: this.finalFees,                              // fee from nick sales (to the network wallet)
        nickFees: this.finalNickFees,                      // payments for new nicks (to the network wallet)
        feeAddress: this.feeAddress,
        feeBalance: this.final.balance(this.feeAddress).count,
        nicks: [...this.finalNicks.keys()].filter((k) => !k.startsWith('#')).length,
      },
      rewards: [...rewards].map(([a, c]) => ({ name: this.nameOf(a), address: a, count: c })).sort((a, b) => b.count - a.count),
      stakes: [...stakes].map(([pub, e]) => ({
        name: this.validatorName(pub),
        pub,
        total: e.total,
        by: [...e.by].map(([a, c]) => ({ name: this.nameOf(a), count: c })),
      })).sort((a, b) => b.total - a.total),
    };
  }

  start() {
    if (this.loadSummary) this.log(this.loadSummary);
    if (this.loadWarning) this.log(this.loadWarning);
    this.p2p.start();
    this.consensus.start();
    const role = this.consensus.key ? `key ${this.validatorName(this.consensus.key.pub)}` : 'no validator key';
    this.log(`${this.id} (${role}) listening on TCP :${this.p2p.port} · objects: ${this.pool.size} · seals: ${this.seals.length}`);
  }

  log(msg) {
    if (this.loading) return;
    this.events.push({ t: Date.now(), msg });
    if (this.events.length > 100) this.events.shift();
    this.emit('log', msg);
  }

  describe(o) {
    if (!o) return '?';
    if (isEvidence(o)) return `evidence: ${this.validatorName(offenderOf(o))} ${o.v === 2 ? 'proposed two different seals' : 'voted twice'} at height ${o.a.h}`;
    if (isProposal(o)) return `proposal «${o.title}» from ${this.nameOf(addressOf(o.from))}${Object.keys(o.changes).length ? `: ${Object.entries(o.changes).map(([k, v]) => `${k}=${v}`).join(', ')}` : ''}${o.version ? ` · version ${o.version}` : ''}`;
    if (isBallot(o)) return `${this.nameOf(addressOf(o.from))} votes «${o.choice}» (${o.proposal.slice(0, 8)})`;
    if (isGuard(o)) return `${this.nameOf(addressOf(o.from))}: guardians ${o.guardians.map((a) => this.nameOf(a)).join(', ') || '—'}${o.guardians.length ? ` (${o.threshold} to recover)` : ''}, limit ${o.limit === null ? 'none' : xpc(o.limit) + '/day'}${o.co ? ' · signed by a guardian' : ''}`;
    if (isRecover(o)) return `guardians (${o.sigs.length}) ask to move everything from ${this.nameOf(o.account)} to ${this.nameOf(o.to)}`;
    if (isRCancel(o)) return `${this.nameOf(addressOf(o.from))} cancels the recovery request`;
    if (isRankOp(o)) return describeRankOp(o, this.nameOf, this.finalRanks);
    if (isTokenOp(o)) {
      const who = this.nameOf(addressOf(o.from));
      const sy = (asset) => (asset === 'XPC' ? 'XPC' : this.finalTokens.tokens.get(asset)?.symbol ?? asset.slice(0, 8));
      const amt = (asset, n) => (asset === 'XPC' ? xpc(n) : `${n} ${sy(asset)}`);
      if (o.op === 'launch') return `${who} launches ${o.a.symbol}·${this.serviceTag(o.a.service)} «${o.a.name}»${o.a.buy ? ` and buys first for ${xpc(o.a.buy)}` : ''}`;
      if (o.op === 'lpcfg') return `${who} sets the fees of their launchpad: ${o.a.feeBps / 100}% (author ${o.a.authorBps / 100}% of it)`;
      if (o.op === 'buy' || o.op === 'sell' || o.op === 'swap') {
        const lab = this.tokenLabel(this.finalTokens.tokens.get(o.a.id)) ?? o.a.id.slice(0, 8);
        if (o.op === 'buy') return `${who} buys ${lab} for up to ${xpc(o.a.xpc)}`;
        if (o.op === 'sell') return `${who} sells ${o.a.amount / 1e6} ${lab}`;
        return `${who} swaps ${o.a.give === 'XPC' ? xpc(o.a.amount) : `${o.a.amount / 1e6} ${lab}`} in the ${lab} pool`;
      }
      if (o.op === 'retire') return `${who} retires ${this.tokenLabel(this.finalTokens.tokens.get(o.a.id)) ?? o.a.id.slice(0, 8)} (deposit back)`;
      if (o.op === 'lpclose') return `${who} closes their launchpad (deposit back)`;
      if (o.op === 'relay') return o.a.url ? `${who} runs a messenger relay at ${o.a.url}` : `${who} closes their messenger relay (deposit back)`;
      if (o.op === 'split') return `${who} opens a shared payment of ${xpc(o.a.goal)} to ${this.nameOf(o.a.to)}${o.a.parts ? ` from ${o.a.parts.length} payers` : ' (anyone can chip in)'}${o.a.memo ? ` «${o.a.memo}»` : ''}`;
      if (o.op === 'chip') return `${who} pays ${xpc(o.a.amount)} into a shared payment`;
      if (o.op === 'unsplit') return `${who} cancels a shared payment (everyone is refunded)`;
      if (o.op === 'offer') return `${who} offers ${amt(o.a.give, o.a.giveAmount)} for ${amt(o.a.want, o.a.wantAmount)}${o.a.to ? ` (to ${this.nameOf(o.a.to)})` : ''}`;
      if (o.op === 'take' || o.op === 'cancel') {
        const x = offersOf(this.finalTokens).get(o.a.id);
        const what = x ? `${amt(x.give, x.giveAmount)} ⇄ ${amt(x.want, x.wantAmount)}` : o.a.id.slice(0, 8);
        return `${who} ${o.op === 'take' ? 'takes' : 'cancels'} the offer ${what}`;
      }
      const sym = o.op === 'create' ? (o.a.service ? `${o.a.symbol}·${this.serviceTag(o.a.service)}` : o.a.symbol) : this.tokenLabel(this.finalTokens.tokens.get(o.a.id)) ?? o.a.id.slice(0, 8);
      return `${who} ${{ create: `creates ${sym} «${o.a.name}» (${o.a.supply})`, mint: `mints ${o.a.amount} ${sym} → ${this.nameOf(o.a.to)}`, send: `${o.a.amount} ${sym} → ${this.nameOf(o.a.to)}${o.a.memo ? ` · «${o.a.memo}»` : ''}`, burn: `burns ${o.a.amount} ${sym}`, freeze: `turns off minting of ${sym}` }[o.op]}`;
    }
    if (isRandOp(o)) return `${this.nameOf(addressOf(o.from))} ${o.op === 'commit' ? `commits a secret${o.a.note ? ` for «${o.a.note}»` : ''}` : `reveals secret ${o.a.id.slice(0, 8)}`}`;
    if (isEscrow(o)) {
      const who = this.nameOf(addressOf(o.from));
      if (o.op === 'lock') return `${who} locks ${xpc(o.a.amount)} for ${this.nameOf(o.a.to)} under hash ${o.a.hash.slice(0, 8)}…`;
      if (o.op === 'unlock') return `${who} unlocks ${o.a.id.slice(0, 8)} with the secret`;
      if (o.op === 'vault') return `${who} creates vault «${o.a.name}» (${o.a.threshold} of ${o.a.members.length})`;
      if (o.op === 'deposit') return `${who} deposits ${xpc(o.a.amount)} into vault ${o.a.id.slice(0, 8)}`;
      if (o.op === 'spend') return `${who} proposes paying ${xpc(o.a.amount)} to ${this.nameOf(o.a.to)} from vault ${o.a.id.slice(0, 8)}`;
      if (o.op === 'sub') return `${who} subscribes ${this.nameOf(o.a.to)}: ${xpc(o.a.amount)} every ${fmtDuration(o.a.period)}${o.a.count ? `, ${o.a.count} times` : ''}`;
      if (o.op === 'collect' || o.op === 'unsub') return `${who} ${o.op === 'collect' ? 'collects' : 'ends'} subscription ${o.a.id.slice(0, 8)}`;
      if (o.op === 'later') return `${who} schedules ${xpc(o.a.amount)} to ${this.nameOf(o.a.to)} for ${new Date(o.a.at).toISOString().slice(0, 16).replace('T', ' ')}`;
      if (o.op === 'recall') return `${who} calls back scheduled payment ${o.a.id.slice(0, 8)}`;
      if (o.op === 'approve' || o.op === 'revoke') return `${who} ${o.op === 'approve' ? 'approves' : 'withdraws'} vault payment ${o.a.id.slice(0, 8)}`;
      if (o.op === 'open') return `${who} opens a deal with ${this.nameOf(o.a.to)} for ${xpc(o.a.amount)}${o.a.arbiter ? ` (arbiter ${this.nameOf(o.a.arbiter)})` : ''}${o.a.memo ? ` «${o.a.memo}»` : ''}`;
      const what = { release: 'releases the money to the seller', refund: 'refunds the buyer', ship: `marks «shipped»${o.a.note ? ` (${o.a.note})` : ''}`, dispute: `opens a dispute${o.a.note ? `: ${o.a.note}` : ''}`, claim: 'claims the money after the buyer stayed silent' }[o.op];
      return `${who} ${what} in deal ${o.a.id.slice(0, 8)}`;
    }
    if (isProfile(o)) return `profile ${this.nameOf(addressOf(o.from))}${o.name ? ` «${o.name}»` : ''}, version ${o.n}`;
    if (o.nick?.op === 'claim') return `${this.nameOf(senderOf(o))} claims @${o.nick.name} (fee ${xpc(count(outputsOf(o)))} to the network wallet)`;
    if (o.nick?.op === 'buy') return `${this.nameOf(senderOf(o))} buys @${o.nick.name} from ${this.nameOf(o.to)} for ${xpc(o.nick.price)}${o.nick.give ? ` + their @${o.nick.give}` : ''}`;
    if (o.co) return `${this.describe({ ...o, co: null })} · second signature ${this.nameOf(addressOf(o.co.by))}`;
    if (o.mint) return `reward ${this.nameOf(o.to)} ${xpc(count(o.ranges))} (seal #${o.h})`;
    if (isUndo(o)) {
      const t = this.pool.get(o.target);
      return `↩ undo: ${t ? this.describe(t) : o.target.slice(0, 8)}`;
    }
    const who = this.nameOf(senderOf(o));
    if (o.lock) return `${who} stakes ${xpc(count(outputsOf(o)))} on ${this.validatorName(o.lock)}`;
    const fromLocked = o.moves.some((m) => this.pool.get(m.parent)?.lock);
    if (fromLocked && o.to === senderOf(o)) return `${who} unstakes ${xpc(count(outputsOf(o)))}`;
    return `${who} → ${this.nameOf(o.to)} ${xpc(count(outputsOf(o)))}${o.memo ? ` · «${o.memo}»` : ''}`;
  }

  lastSealId() {
    return this.seals.length ? sealKey(this.seals[this.seals.length - 1].seal) : this.net;
  }

  fingerprint() {
    return hash([...this.lattice.order].sort().join(',')).slice(0, 8);
  }

  pendingIds(limit = 500) {
    return this.lattice.order.slice(1).filter((id) => !this.final.xs.has(id)).slice(0, limit);
  }

  deadline(x) {
    return x.time + x.hold;
  }

  // An undo made it in time if this node saw it before the end of the window (+ allowance).
  #onTime(u, slack = SKEW) {
    const t = this.pool.get(u.target);
    return Boolean(t) && (this.firstSeen.get(u.z) ?? Infinity) <= this.deadline(t) + slack;
  }

  stateOf(id) {
    if (this.final.xs.has(id) || this.finalUndos.has(id)) return 'final';
    const d = this.dead.get(id);
    if (d) return d;
    if (this.lattice.xs.has(id)) return 'accepted';
    if (this.blocked.has(id)) return 'blocked';
    if (this.lattice.conflicts.some((c) => c.x.z === id)) return 'conflict';
    const o = this.pool.get(id);
    if (isEvidence(o)) return this.finalEvidence.has(id) ? 'final' : 'accepted';
    if (isGuardKind(o)) return this.finalGuardIds.has(id) ? 'final' : 'accepted';
    if (isGovKind(o)) return this.finalGovIds.has(id) ? 'final' : 'accepted';
    if (isRankOp(o)) return this.finalRankIds.has(id) ? 'final' : 'accepted';
    if (isEscrow(o)) return this.finalEscrowIds.has(id) ? 'final' : 'accepted';
    if (isTokenOp(o)) return this.finalTokenIds.has(id) ? 'final' : 'accepted';
    if (isRandOp(o)) return this.finalRandIds.has(id) ? 'final' : 'accepted';
    if (isProfile(o)) {
      if (this.finalProfileIds.has(id)) return 'final';
      const owner = addressOf(o.from);
      const cur = this.finalProfiles.get(owner);
      return cur && o.n <= cur.n ? 'rejected' : 'accepted';
    }
    if (isUndo(o)) return this.final.xs.has(o.target) || !this.#onTime(o) ? 'rejected' : 'accepted';
    if (this.orphans.has(id)) return 'orphan';
    return 'unknown';
  }

  // Payments to an address (for shops and services): newest first; memo — only with this reference.
  // Taken from the working lattice (both final ones and those still waiting for a seal) — state says which.
  paymentsTo(address, { memo = null, limit = 50 } = {}) {
    const out = [];
    const L = this.lattice;
    for (let k = L.order.length - 1; k >= 0 && out.length < limit; k--) {
      const x = L.xs.get(L.order[k]);
      if (!x || x.genesis || x.mint || x.to !== address || senderOf(x) === address) continue;
      if (memo !== null && x.memo !== memo) continue;
      out.push({ z: x.z, from: senderOf(x), fromNick: this.nickOf(senderOf(x)), amount: count(outputsOf(x)), memo: x.memo ?? null, time: x.time, state: this.stateOf(x.z), sealedAt: this.sealedAt(x.z) });
    }
    return out;
  }

  // Transfers of an address not sealed yet (for the wallet: what can be undone).
  pendingOf(address) {
    const now = Date.now();
    const out = [];
    for (const [id, o] of this.pool) {
      if (isUndo(o) || isEvidence(o) || isProfile(o) || isGuardKind(o) || isGovKind(o) || isRankOp(o) || isEscrow(o) || isTokenOp(o) || isRandOp(o) || senderOf(o) !== address || this.final.xs.has(id) || this.dead.has(id)) continue;
      const left = Math.max(0, this.deadline(o) - now);
      out.push({ z: id, text: this.describe(o), seq: o.seq, hold: o.hold, left, state: this.stateOf(id), cancellable: o.hold > 0 && left > 0 && !this.dead.has(id) });
    }
    return out.sort((a, b) => b.seq - a.seq);
  }

  // Proof for a light client: history of token #n + certificates of the seals covering it.
  // through — the client's checkpoint height: epoch seals are given at least up to it (so it can check the chain).
  proof(n, { through = 0 } = {}) {
    const path = this.lattice.trace(n);
    if (!path) return null;
    const idx = [...new Set(path.map((x) => this.sealOf.get(x.z)).filter((i) => i !== undefined))].sort((a, b) => a - b);
    const seals = idx.map((i) => this.sealEntry(i));
    // The last epoch seals up to the needed height: from them the light client learns the validator set.
    const maxH = Math.max(seals.length ? seals[seals.length - 1].seal.h : 0, Math.min(through, this.seals.length) + 1);
    const epochs = this.seals.map((e, i) => (e.seal.next !== null && e.seal.h < maxH ? this.sealEntry(i) : null)).filter(Boolean);
    return { path, seals, epochs };
  }

  // Checkpoint for light clients: the last epoch-change seal (its key, the set in force after it, and the certificate).
  // An app builds { h, seal, set } into its code and updates it with every release; then forging the validator set
  // with old keys of former validators (a «long-range» attack) no longer works — the epoch chain must pass through it.
  checkpoint() {
    for (let i = this.seals.length - 1; i >= 0; i--) {
      const e = this.seals[i];
      if (e.seal.next === null) continue;
      const full = this.sealEntry(i);
      return { h: e.seal.h, seal: sealKey(e.seal), set: e.seal.next, time: e.seal.time, cert: full.votes ? full : null };
    }
    return { h: 0, seal: this.net, set: this.genesisSet, time: this.config.genesis.time, cert: null };
  }

  setOnline(on) {
    this.p2p.setOnline(on);
    this.log(on ? 'back online' : 'disconnected from the network');
  }

  #parentsOf(x) {
    return [x.seq > 1 ? x.prev : null, ...(Array.isArray(x.moves) ? x.moves : []).map((m) => m?.parent)].filter(Boolean);
  }

  // ───────────── intake ─────────────

  receive(o, from = null, label = null) {
    const id = o?.z;
    if (!isHash(id)) {
      if (from) this.p2p.strike(from, 'bad object');
      return { status: 'invalid', error: 'the object is damaged' };
    }
    if (id === this.net || this.pool.has(id)) return { status: 'known' };
    if (this.orphans.has(id)) return { status: 'orphan' };
    const src = label ?? (from ? `from ${from.name ?? from.id}` : 'from a user');
    if (Number.isSafeInteger(o.time) && o.time > Date.now() + MAX_FUTURE && !this.loading) {
      if (from) this.p2p.strike(from, 'time in the future');
      return { status: 'invalid', error: 'time in the future' };
    }
    if (isEvidence(o)) return this.#receiveEvidence(o, from, src);
    // Automatic difficulty — for ALL objects with work (audit: before, only for X). What we asked for ourselves
    // (needed to check a seal) is taken with the base work.
    if (!this.loading) {
      const now = Date.now();
      // Only what paid the base work counts as load.
      const got = Number.isSafeInteger(o.i) ? zeroBits(workHash(id, o.i)) : 0;
      if (got >= this.config.work) this.arrivals.push(now);
      if (this.arrivals.length > 50_000 || this.arrivals[0] < now - 30_000) this.arrivals = this.arrivals.filter((a) => a > now - 30_000);
      if (!this.asked.has(id) && Number.isSafeInteger(o.i)) {
        const need = this.requiredBits(now) + (o.nick?.op === 'claim' ? xWork(o, 0, this.nickRules) : 0);
        if (got < need) {
          if (!from) this.log(`${src}: not enough work (${got} bits, ${need} needed now): the network is busy`);
          return { status: 'rejected', error: `not enough work: ${got} bits, the network asks for ${need} now (GET /work)`, need };
        }
      }
      // Audit: a profile and protection settings cost only work — every new key could flood memory.
      // Now — only from accounts that already have something under a seal (≥ 1 XPC), or from validators.
      // Audit 2026-12 (C-2): randomness records too (they were open to any new key), and at most MAX_RAND_WAITING
      // of them wait at once (each new one is checked against all waiting ones). Node policy: seal rules do not change,
      // and an action asked for to check a seal is always taken.
      if ((isProfile(o) || isGuard(o) || isRandOp(o)) && isPub(o.from) && !this.asked.has(id)) {
        const who = addressOf(o.from);
        if (this.final.balance(who).count < this.rules.minBalanceForSettings && !stakesOf(this.final).has(o.from)) {
          return { status: 'rejected', error: `profiles, guardians and randomness records need an account with at least ${xpc(this.rules.minBalanceForSettings)}` };
        }
        if (isRandOp(o) && [...this.pool.entries()].filter(([pid, q]) => isRandOp(q) && !this.finalRandIds.has(pid)).length >= MAX_RAND_WAITING) {
          return { status: 'rejected', error: 'too many randomness records are waiting for a seal: try again in a minute' };
        }
      }
    }
    if (isProfile(o)) return this.#receiveProfile(o, from, src);
    if (isGuardKind(o)) return this.#receiveGuardKind(o, from, src);
    if (isGovKind(o)) return this.#receiveGov(o, from, src);
    if (isRankOp(o)) return this.#receiveRank(o, from, src);
    if (isEscrow(o)) return this.#receiveEscrow(o, from, src);
    if (isTokenOp(o)) return this.#receiveKind(o, from, src, checkTokenOp, (q) => this.tokenProblem(q));
    if (isRandOp(o)) return this.#receiveKind(o, from, src, checkRandOp, (q) => this.randProblem(q));
    return isUndo(o) ? this.#receiveUndo(o, from, src) : this.#receiveX(o, from, src);
  }

  // ───────────── profiles and nicks ─────────────

  nickOf(address) {
    return this.finalNickOf.get(address) ?? null;
  }

  addressOfNick(nick) {
    const k = String(nick).replace(/^@/, '').toLowerCase();
    return k.startsWith('#') ? null : this.finalNicks.get(k) ?? null;
  }

  nickVersion(nick) {
    return XNode.nickVer(this.finalNicks, String(nick).replace(/^@/, '').toLowerCase());
  }

  // Apply a nick action from an X to the maps «nick → address» and «address → nick». Throws if not allowed.
  // One function for every place (intake, candidates, seal, rebuild) — so the rules are the same everywhere.
  // Returns 'claim' | 'buy' | null.
  // The nick version is stored in the same map under the key «#v:nick» (nicks never contain «#») — so it
  // is copied along with the state everywhere without a separate map.
  static nickVer(nicks, name) { return nicks.get('#v:' + name) ?? 0; }
  static bumpNick(nicks, name) { nicks.set('#v:' + name, XNode.nickVer(nicks, name) + 1); }

  #applyNick(x, nicks, nickOf, t = Date.now()) {
    const n = x.nick;
    if (!n) return null;
    const owner = senderOf(x);
    const r = this.nickRules;
    if (n.op === 'claim') {
      if (x.to !== this.feeAddress) bad('the nick fee goes to the network wallet');
      if (count(outputsOf(x)) !== this.rules.nickFee) bad(`a nick costs exactly ${xpc(this.rules.nickFee)}`);
      const holder = nicks.get(n.name);
      if (holder === owner) bad(`@${n.name} is already yours`);
      // To everyone else reserved nicks simply look taken.
      if (holder || (r.reserved.has(nickHash(n.name)) && owner !== r.reservedOwner)) bad(`@${n.name} is already taken`);
      const need = xWork(x, this.config.work, r);
      if (zeroBits(workHash(x.z, x.i)) < need) bad(`a ${[...n.name].length}-character nick needs more work (${need} bits)`);
      const old = nickOf.get(owner);
      if (old) { nicks.delete(old); XNode.bumpNick(nicks, old); } // the old nick is freed
      nicks.set(n.name, owner);
      XNode.bumpNick(nicks, n.name);
      nickOf.set(owner, n.name);
      return 'claim';
    }
    const seller = addressOf(n.seller);
    if (seller === owner) bad('you cannot buy a nick from yourself');
    if (n.expires - x.time > this.rules.offerMaxMs) bad(`the offer lasts longer than ${fmtDuration(this.rules.offerMaxMs)}`);
    if (nicks.get(n.name) !== seller) bad(`the seller no longer owns @${n.name}`);
    if (n.give !== null && nicks.get(n.give) !== owner) bad(`you do not own @${n.give} to give in exchange`);
    const buyerOld = nickOf.get(owner);
    // Audit: the deadline goes by the seal time (before, by the time the buyer writes into the X — it could be «wound back»).
    if (t > n.expires) bad('the offer has expired');
    if (XNode.nickVer(nicks, n.name) !== n.ver) bad(`the offer is void: @${n.name} has changed owner since`);
    nicks.delete(n.name);
    nickOf.delete(seller);
    if (buyerOld) { nicks.delete(buyerOld); nickOf.delete(owner); XNode.bumpNick(nicks, buyerOld); }
    if (n.give !== null) { nicks.set(n.give, seller); nickOf.set(seller, n.give); }
    nicks.set(n.name, owner);
    XNode.bumpNick(nicks, n.name);
    nickOf.set(owner, n.name);
    return 'buy';
  }

  // Check without changing state: what is wrong with a nick action relative to the final state (null — all good).
  nickProblem(x) {
    try { this.#applyNick(x, new Map(this.finalNicks), new Map(this.finalNickOf)); return null; } catch (e) { return e.message; }
  }

  // Messenger keys in a profile: protocol 3+, only for an account with a nick, the relay — a service with «messenger».
  msgProfileProblem(o, owner, nickOf, tokens) {
    if (!('msg' in o)) return null;
    if (!(this.netVersion >= CAPS_VERSION)) return `messenger keys switch on with protocol version ${CAPS_VERSION}`;
    if (o.msg === null) return null; // removing the keys is always allowed
    if (!nickOf.get(owner)) return 'the messenger is for accounts with a nick';
    if (o.msg.relay !== null && !relaysOf(tokens ?? this.finalTokens).has(o.msg.relay)) return 'no such messenger relay';
    return null;
  }

  // Messenger: an account's public keys and its relay (null — none published).
  msgKeysOf(address) {
    const m = this.finalProfiles.get(address)?.msg ?? null;
    if (!m) return null;
    const r = m.relay ? relaysOf(this.finalTokens).get(m.relay) : null;
    return { address, nick: this.nickOf(address), x: m.x, k: m.k, relay: m.relay, relayUrl: r?.url ?? null };
  }

  // Relays that can keep mailboxes now: active services with «messenger» and a relay address.
  relaysView() {
    return [...relaysOf(this.finalTokens).values()].map((r) => ({ service: r.id, owner: r.owner, name: this.nickOf(r.owner) ? `@${this.nickOf(r.owner)}` : r.owner.slice(0, 10), url: r.url }));
  }

  profileView(address) {
    const cur = this.finalProfiles.get(address) ?? null;
    const pending = [...this.pool.values()].filter((o) => isProfile(o) && !this.finalProfileIds.has(o.z) && addressOf(o.from) === address && this.stateOf(o.z) === 'accepted');
    const show = (p) => p && { name: p.name, bio: p.bio, commission: p.commission, n: p.n, time: p.time, ...('msg' in p ? { msg: p.msg } : {}) };
    return { address, nick: this.nickOf(address), profile: show(cur), pending: pending.map(show) };
  }

  #receiveProfile(p, from, src) {
    let owner;
    try {
      owner = checkProfile(p, this.config.work);
      if (p.net !== this.net) bad('profile from another network');
    } catch (e) {
      if (from) this.p2p.strike(from, e.message);
      this.log(`✗ rejected profile ${src}: ${e.message}`);
      return { status: 'invalid', error: e.message };
    }
    if (!this.loading && !this.asked.has(p.z)) { // asked for = part of a seal being checked: its seal proves it
      const cur = this.finalProfiles.get(owner);
      if (cur && p.n <= cur.n) return { status: 'rejected', error: `version ${p.n} is not newer than the current one (${cur.n})` };
      const mp = this.msgProfileProblem(p, owner, this.finalNickOf, this.finalTokens);
      if (mp) return { status: 'rejected', error: mp };
    }
    this.#admit(p, from);
    this.log(`${src}: ${this.describe(p)}`);
    return { status: 'ok' };
  }

  #receiveGuardKind(o, from, src) {
    try {
      if (o.net !== this.net) bad('from another network');
      if (isGuard(o)) checkGuard(o, this.config.work);
      else if (isRecover(o)) checkRecover(o, this.config.work);
      else checkRCancel(o, this.config.work);
    } catch (e) {
      if (from) this.p2p.strike(from, e.message);
      this.log(`✗ rejected ${src}: ${e.message}`);
      return { status: 'invalid', error: e.message };
    }
    if (!this.loading && !this.asked.has(o.z)) {
      const problem = this.guardProblem(o);
      if (problem) return { status: 'rejected', error: problem };
    }
    this.#admit(o, from);
    this.log(`${src}: ${this.describe(o)}`);
    return { status: 'ok' };
  }

  // Check without changing state (relative to the final one): what is wrong with guard / recover / rcancel.
  guardProblem(o) {
    try {
      this.#applyGuardKind(o, Date.now(), new Map(this.finalGuards), new Map(this.finalRecovers));
      return null;
    } catch (e) {
      return e.message;
    }
  }

  // Apply guard / recover / rcancel to the maps (deterministic; t — seal time).
  #applyGuardKind(o, t, guards, recovers) {
    const R = this.rules;
    if (isGuard(o)) {
      const me = checkGuard(o, this.config.work);
      const e = guards.get(me) ?? { cur: null, pending: null };
      const cur = this.guardOf(me, t, guards);
      const latestN = Math.max(e.cur?.n ?? 0, e.pending?.g.n ?? 0);
      if (o.n <= latestN) bad(`version ${o.n} is not newer than ${latestN}`);
      const base = e.pending && e.pending.at <= t ? { cur: e.pending.g, pending: null } : e;
      const coBy = o.co ? addressOf(o.co.by) : null;
      if (!cur || !cur.guardians.length || (coBy && cur.guardians.includes(coBy))) {
        guards.set(me, { cur: o, pending: null }); // there was no protection yet, or a guardian signed the change — at once
        return 'now';
      }
      guards.set(me, { cur: base.cur, pending: { g: o, at: t + R.guardDelayMs } }); // otherwise — after guardDelayMs
      return 'later';
    }
    if (isRecover(o)) {
      const by = checkRecover(o, this.config.work);
      const g = this.guardOf(o.account, t, guards);
      if (!g || !g.guardians.length) bad('the account has no guardians');
      const ok = by.filter((a) => g.guardians.includes(a));
      if (ok.length !== by.length) bad('signed by someone who is not a guardian of this account');
      if (ok.length < g.threshold) bad(`${g.threshold} guardian signatures needed, got ${ok.length}`);
      if (recovers.has(o.account)) bad('a recovery request is already waiting');
      recovers.set(o.account, { r: o, at: t + R.recoverDelayMs, by: ok });
      return 'recover';
    }
    const me = checkRCancel(o, this.config.work);
    const rec = recovers.get(me);
    if (!rec || rec.r.z !== o.target) bad('no such recovery request (or already done)');
    recovers.delete(me);
    return 'rcancel';
  }

  // ───────────── services and ranks ─────────────

  #rankCtx(nickOf = this.finalNickOf) {
    return { imperator: this.imperator, nickOf, work: this.config.work, netVersion: this.netVersion };
  }

  #receiveRank(o, from, src) {
    try {
      if (o.net !== this.net) bad('from another network');
      checkRankOp(o, this.config.work);
    } catch (e) {
      if (from) this.p2p.strike(from, e.message);
      this.log(`✗ rejected ${src}: ${e.message}`);
      return { status: 'invalid', error: e.message };
    }
    if (!this.loading && !this.asked.has(o.z)) {
      const problem = this.rankProblem(o);
      if (problem) return { status: 'rejected', error: problem };
    }
    this.#admit(o, from);
    this.log(`${src}: ${this.describe(o)}`);
    return { status: 'ok' };
  }

  // What is wrong with an action (relative to the final state + what already waits for a seal). null — all good.
  rankProblem(o) {
    if (!this.imperator) return 'this network has no IMPERATOR: services and ranks are off';
    try {
      const now = Date.now();
      const st = copyRanks(this.finalRanks);
      const ctx = this.#rankCtx();
      for (const [id, q] of this.pool) if (isRankOp(q) && q.z !== o.z && !this.finalRankIds.has(id)) { try { applyRank(q, now, st, ctx); } catch { /* will not apply — does not get in the way */ } }
      applyRank(o, now, st, ctx);
      return null;
    } catch (e) {
      return e.message;
    }
  }

  #receiveEscrow(o, from, src) {
    try {
      if (o.net !== this.net) bad('from another network');
      checkEscrowOp(o, this.config.work);
    } catch (e) {
      if (from) this.p2p.strike(from, e.message);
      this.log(`✗ rejected ${src}: ${e.message}`);
      return { status: 'invalid', error: e.message };
    }
    if (!this.loading && !this.asked.has(o.z)) {
      const problem = this.escrowProblem(o);
      if (problem) return { status: 'rejected', error: problem };
    }
    this.#admit(o, from);
    this.log(`${src}: ${this.describe(o)}`);
    return { status: 'ok' };
  }

  // Tokens and fair randomness: check the form and the signature, then — whether it applies on top of the final state.
  #receiveKind(o, from, src, check, problemOf) {
    try {
      if (o.net !== this.net) bad('from another network');
      check(o, this.config.work);
    } catch (e) {
      if (from) this.p2p.strike(from, e.message);
      this.log(`✗ rejected ${src}: ${e.message}`);
      return { status: 'invalid', error: e.message };
    }
    if (!this.loading && !this.asked.has(o.z)) {
      const problem = problemOf(o);
      if (problem) return { status: 'rejected', error: problem };
    }
    this.#admit(o, from);
    this.log(`${src}: ${this.describe(o)}`);
    return { status: 'ok' };
  }

  #tokenCtx(L, t, nickOf = this.finalNickOf, payouts = []) {
    // L without xs — a «dry» check: then whether tokens are being unlocked is looked up on the final lattice
    return { L, maturing: (pid) => this.#maturingAt(L.xs ? L : this.final, pid, t), work: this.config.work, nickOf, fee: this.rules.tokenFee ?? 0, feeAddress: this.feeAddress, payouts, netVersion: this.netVersion, deposits: this.#deposits() };
  }

  // Refundable deposits of the open protocol (network rules, can be changed by a vote).
  #deposits(R = this.rules) {
    // rules restored from an older checkpoint have no such keys: the defaults of this protocol apply
    return { token: R.tokenDeposit ?? MAIN.tokenDeposit, pad: R.padDeposit ?? MAIN.padDeposit, relay: R.relayDeposit ?? MAIN.relayDeposit };
  }

  depositsLocked(st = this.finalTokens) {
    let n = 0;
    for (const tk of st.tokens.values()) n += tk.deposit ?? 0;
    for (const p of (st.lpcfg ?? new Map()).values()) n += p.deposit ?? 0;
    for (const r of relaysOf(st).values()) n += r.deposit ?? 0;
    return n;
  }

  // Shared payments: open ones first; who — as creator, payer or recipient.
  splitsView({ status = null, who = null, limit = 100 } = {}) {
    const out = [];
    for (const x of [...splitsOf(this.finalTokens).values()].reverse()) {
      if (status && x.status !== status) continue;
      if (who && x.creator !== who && x.to !== who && !(x.parts ?? []).some((p) => p.who === who) && !x.paid.some(([p]) => p === who)) continue;
      out.push(this.#splitView(x));
      if (out.length >= limit) break;
    }
    return out;
  }

  splitView(id) {
    const x = splitsOf(this.finalTokens).get(id);
    return x ? this.#splitView(x) : null;
  }

  #splitView(x) {
    const nm = (a) => ({ address: a, nick: this.nickOf(a) });
    const paidOf = new Map(x.paid);
    return {
      id: x.id, status: x.status, creator: nm(x.creator), to: nm(x.to), goal: x.goal, total: x.total, until: x.until, memo: x.memo,
      opened: x.opened, closed: x.closed, mode: x.parts ? 'list' : 'open',
      parts: x.parts ? x.parts.map((p) => ({ ...nm(p.who), amount: p.amount, paid: paidOf.get(p.who) ?? 0 })) : null,
      paid: x.paid.map(([a, n]) => ({ ...nm(a), amount: n })),
    };
  }

  #randCtx(height) {
    return { work: this.config.work, height, sealKeyAt: (h) => (h >= 1 && h <= this.seals.length ? sealKey(this.seals[h - 1].seal) : null) };
  }

  tokenProblem(o) {
    try {
      const now = Date.now();
      const st = copyTokens(this.finalTokens);
      // no lattice copy: the creation fee is only counted (minus other pending creations of the same account)
      const reserved = new Map();
      const dry = { unspent: (a) => this.final.unspent(a), burn: () => {} };
      for (const [id, q] of this.pool) {
        if (!isTokenOp(q) || q.z === o.z || this.finalTokenIds.has(id)) continue;
        try { applyToken(q, now, st, this.#tokenCtx(dry, now)); if (q.op === 'create' || q.op === 'launch') reserved.set(addressOf(q.from), (reserved.get(addressOf(q.from)) ?? 0) + (this.rules.tokenFee ?? 0)); } catch { /* will not apply — does not get in the way */ }
      }
      applyToken(o, now, st, this.#tokenCtx(dry, now));
      if (o.op === 'create') {
        const who = addressOf(o.from);
        const free = this.final.unspent(who).filter((u) => !u.lock && !this.#maturingAt(this.final, u.parent, now)).reduce((s, u) => s + count(u.ranges), 0);
        if (free - (reserved.get(who) ?? 0) < (this.rules.tokenFee ?? 0)) return `creating a token costs ${xpc(this.rules.tokenFee ?? 0)}: not enough free XPC (another creation is already waiting for a seal)`;
      }
      return null;
    } catch (e) { return e.message; }
  }

  randProblem(o) {
    try {
      const now = Date.now();
      const st = new Map(this.finalRands);
      const ctx = this.#randCtx(this.seals.length + 1);
      for (const [id, q] of this.pool) if (isRandOp(q) && q.z !== o.z && !this.finalRandIds.has(id)) { try { applyRand(q, now, st, ctx); } catch { /* */ } }
      applyRand(o, now, st, ctx);
      return null;
    } catch (e) { return e.message; }
  }

  // Swap offers: open ones first by default; asset filters either side.
  offersView({ status = 'open', asset = null, who = null, limit = 100 } = {}) {
    const out = [];
    const sym = (a) => (a === 'XPC' ? 'XPC' : this.finalTokens.tokens.get(a)?.symbol ?? null);
    for (const x of [...offersOf(this.finalTokens).values()].reverse()) {
      if (status && x.status !== status) continue;
      if (asset && x.give !== asset && x.want !== asset) continue;
      if (who && x.maker !== who && x.taker !== who && x.to !== who) continue;
      out.push({ ...x, giveSymbol: sym(x.give), wantSymbol: sym(x.want), makerNick: this.nickOf(x.maker), takerNick: x.taker ? this.nickOf(x.taker) : null, expired: x.status === 'open' && Date.now() >= x.until });
      if (out.length >= limit) break;
    }
    return out;
  }

  offerView(id) {
    const x = offersOf(this.finalTokens).get(id);
    if (x) return this.offersView({ status: null, limit: 1e9 }).find((y) => y.id === id) ?? null;
    const o = this.pool.get(id);
    return isTokenOp(o) && o.op === 'offer' && !this.finalTokenIds.has(id) ? { id, status: 'waiting', maker: addressOf(o.from), give: o.a.give, giveAmount: o.a.giveAmount, want: o.a.want, wantAmount: o.a.wantAmount, to: o.a.to, until: o.a.until } : null;
  }

  // A short tag of a launchpad for token symbols: its owner's nick, else the id prefix.
  serviceTag(sid) {
    const owner = this.finalTokens.lpcfg?.get(sid)?.owner;
    return (owner && this.nickOf(owner)) || sid.slice(0, 8);
  }

  // The launchpad of an account (open protocol): its id, and its settings if it is open.
  padOf(address) {
    const id = padIdOf(address);
    const p = this.finalTokens.lpcfg?.get(id) ?? null;
    return { id, open: Boolean(p), ...(p ? { feeBps: p.feeBps, authorBps: p.authorBps, deposit: p.deposit } : {}), relay: relaysOf(this.finalTokens).get(id) ?? null, deposits: this.#deposits() };
  }

  tokenLabel(t) {
    return t ? (t.service ? `${t.symbol}·${this.serviceTag(t.service)}` : t.symbol) : null;
  }

  #tokenExtra(t) {
    return { issuerNick: this.nickOf(t.issuer), label: this.tokenLabel(t), ...(t.service ? { serviceName: this.serviceTag(t.service) } : {}) };
  }

  // Launchpad: tokens on curves and in pools, newest first. status: curve | pool | null (all).
  curvesView({ service = null, status = null, limit = 100 } = {}) {
    const out = [];
    for (const c of [...curvesOf(this.finalTokens).values()].reverse()) {
      if ((service && c.service !== service) || (status && c.status !== status)) continue;
      out.push(this.curveView(c.id));
      if (out.length >= limit) break;
    }
    return out;
  }

  curveView(id) {
    const c = curvesOf(this.finalTokens).get(id);
    const t = this.finalTokens.tokens.get(id);
    if (!c || !t) return null;
    const sold = Number(CURVE_TOKENS) - c.left;
    return {
      id, symbol: t.symbol, label: this.tokenLabel(t), name: t.name, about: t.about, image: t.image, decimals: t.decimals, supply: t.supply,
      service: c.service, serviceName: this.serviceTag(c.service), author: c.author, authorNick: this.nickOf(c.author),
      status: c.status, opened: c.opened, graduated: c.graduated, price: priceOf(c),
      curve: c.status === 'curve' ? { xpc: c.x, sold, left: c.left, progress: sold / Number(CURVE_TOKENS), vx: c.vx, vt: c.vt } : null,
      pool: c.pool ?? null, fees: this.launchFees(c.service),
    };
  }

  launchFees(service) {
    const cfg = this.finalTokens.lpcfg?.get(service) ?? { feeBps: 0, authorBps: 0 };
    return { feeBps: cfg.feeBps, authorBps: cfg.authorBps, maxFeeBps: MAX_FEE_BPS, poolFeeBps: 30 };
  }

  // What a trade would give now (no promise: the seal decides; send minOut a bit lower).
  launchQuote(id, { op, amount, give = 'XPC' }) {
    const c = curvesOf(this.finalTokens).get(id);
    if (!c) return null;
    const cfg = this.finalTokens.lpcfg?.get(c.service) ?? { feeBps: 0, authorBps: 0 };
    if (op === 'buy') return c.status === 'curve' ? quoteBuy(c, amount, cfg) : null;
    if (op === 'sell') return c.status === 'curve' ? quoteSell(c, amount, cfg) : null;
    if (op === 'swap') return c.status === 'pool' ? quoteSwap(c.pool, give, amount, cfg) : null;
    return null;
  }

  tokensView() {
    return [...this.finalTokens.tokens.values()].map((t) => ({ ...t, ...this.#tokenExtra(t) })).sort((a, b) => b.created - a.created);
  }

  tokenView(id) {
    const t = this.finalTokens.tokens.get(id);
    if (!t) return null;
    const holders = [];
    for (const [k, v] of this.finalTokens.balances) if (k.startsWith(id + '|')) holders.push({ address: k.slice(17), nick: this.nickOf(k.slice(17)), amount: v });
    holders.sort((a, b) => b.amount - a.amount);
    return { ...t, ...this.#tokenExtra(t), holders: holders.length, top: holders.slice(0, 50) };
  }

  tokensOf(address) {
    const out = [];
    for (const [k, v] of this.finalTokens.balances) {
      if (!k.endsWith('|' + address)) continue;
      const t = this.finalTokens.tokens.get(k.slice(0, 16));
      if (t) out.push({ id: t.id, symbol: t.symbol, label: this.tokenLabel(t), name: t.name, decimals: t.decimals, amount: v });
    }
    return out;
  }

  randView(id) {
    const r = this.finalRands.get(id);
    if (!r) return null;
    return { ...r, byNick: this.nickOf(r.by), sealUsed: r.at + 1, check: r.secret ? 'hash(secret) = c, result = hash("xchain/rand/v1|" + secret + "|" + key of seal ' + (r.at + 1) + ')' : null };
  }

  // What is wrong with a deal action (relative to the final state + what already waits for a seal). No lattice copy:
  // opening only counts free XPC (a «dry» burn), but takes other pending openings into account.
  escrowProblem(o) {
    try {
      const now = Date.now();
      const st = copyEscrows(this.finalEscrows);
      const reserved = new Map();
      const dry = {
        unspent: (a) => this.final.unspent(a),
        burn: (parent, ranges, by) => reserved.set(by, (reserved.get(by) ?? 0) + count(ranges)),
      };
      const ctx = { L: dry, maturing: (pid) => this.#maturingAt(this.final, pid, now), work: this.config.work, payouts: [], netVersion: this.netVersion };
      const mine = [];
      for (const [id, q] of this.pool) if (isEscrow(q) && q.z !== o.z && !this.finalEscrowIds.has(id)) mine.push(q);
      // Other openings of the same buyer waiting for a seal already «take» their XPC.
      const fe = this.finalEscrows;
      const payer = burnerOf(o, fe)?.who ?? addressOf(o.from);
      const busy = mine.filter((q) => burnerOf(q, fe)?.who === payer).reduce((s, q) => s + burnerOf(q, fe).amount, 0);
      for (const q of mine) if (!burnerOf(q, fe)) { try { applyEscrow(q, now, st, ctx); } catch { /* will not apply — does not get in the way */ } }
      const burn = burnerOf(o, fe);
      if (burn) {
        const free = this.final.unspent(payer).filter((u) => !u.lock && !this.#maturingAt(this.final, u.parent, now)).reduce((s, u) => s + count(u.ranges), 0);
        if (free - busy < burn.amount) return `not enough free XPC${burn.who !== addressOf(o.from) ? ' on the payer’s account' : ''}: have ${xpc(free - busy)}, need ${xpc(burn.amount)}`;
      }
      applyEscrow(o, now, st, ctx);
      return null;
    } catch (e) {
      return e.message;
    }
  }

  // Are the tokens of X parent still being unlocked (at time t)?
  #maturingAt(L, parent, t) {
    const p = L.xs.get(parent);
    if (!p || !unbondingFrom(L, p)) return false;
    const at = this.sealTimeOf(p.z);
    return !(at !== null && at + this.rules.unbondMs <= t);
  }

  escrowView(id) {
    const e = this.finalEscrows.get(id);
    if (!e) {
      const o = this.pool.get(id);
      return isEscrow(o) && o.op === 'open' && !this.finalEscrowIds.has(id) ? { id, status: 'waiting', payer: addressOf(o.from), to: o.a.to, arbiter: o.a.arbiter, amount: o.a.amount, until: o.a.until, memo: o.a.memo } : null;
    }
    const name = (a) => (a ? this.nameOf(a) : null);
    if (e.type === 'vault') {
      const spends = [...this.finalEscrows.values()].filter((x) => x.type === 'vspend' && x.vault === id).sort((a, b) => b.opened - a.opened).slice(0, 50)
        .map((x) => ({ ...x, toName: name(x.to), byName: name(x.by), approvalNames: x.approvals.map(name), expired: x.status === 'open' && Date.now() >= x.until }));
      return { ...e, memberNames: e.members.map(name), spends };
    }
    if (e.type === 'vspend') { const v = this.finalEscrows.get(e.vault); return { ...e, toName: name(e.to), byName: name(e.by), approvalNames: e.approvals.map(name), threshold: v?.threshold ?? null, vaultName: v?.name ?? null, expired: e.status === 'open' && Date.now() >= e.until }; }
    return { ...e, payerName: name(e.payer), toName: name(e.to), arbiterName: name(e.arbiter), late: Date.now() >= e.until };
  }

  escrowsOf(address) {
    const inVault = (e) => e.type === 'vspend' && this.finalEscrows.get(e.vault)?.members.includes(address);
    return [...this.finalEscrows.values()].filter((e) => e.payer === address || e.to === address || e.arbiter === address || e.members?.includes(address) || inVault(e))
      .map((e) => ({ ...this.escrowView(e.id), role: e.type === 'vault' || inVault(e) ? 'member' : e.payer === address ? 'payer' : e.to === address ? (e.type ? 'recipient' : 'seller') : 'arbiter' }))
      .sort((a, b) => b.opened - a.opened);
  }

  // Public view: the rank of an address, access level.
  rankOf(address) {
    const st = this.finalRanks;
    const level = accessOf(st, address, this.#rankCtx());
    if (address === this.imperator) return { rank: 1, name: RANK_NAMES[1], roman: 'I', title: RANK_NAMES[1], level, service: null };
    const r = st.ranks.get(address);
    if (!r) return { rank: null, name: null, roman: null, title: null, level, service: null };
    const s = st.services.get(r.service);
    return { rank: r.rank, name: RANK_NAMES[r.rank], roman: RANK_ROMAN[r.rank], title: titleOf(s, r.rank), level, since: r.since, by: r.by, service: s ? { id: s.id, name: s.name, url: s.url, status: s.status } : null };
  }

  serviceView(s, { members = true } = {}) {
    const st = this.finalRanks;
    const headRank = s.head ? st.ranks.get(s.head)?.rank ?? null : null;
    const nick = (a) => (a ? this.nickOf(a) : null);
    const out = {
      id: s.id, name: s.name, url: s.url, about: s.about, status: s.status, at: s.at, decidedAt: s.decidedAt, reason: s.reason,
      by: s.by, byNick: nick(s.by), head: s.head, headNick: nick(s.head),
      tier: headRank, tierName: headRank ? RANK_NAMES[headRank] : null, tierRoman: headRank ? RANK_ROMAN[headRank] : null,
      titles: { 3: titleOf(s, 3), 4: titleOf(s, 4), 5: titleOf(s, 5) }, limits: s.limits,
      caps: capsOf(st, s.id), grants: s.caps ?? [], relay: s.relay ?? null,
    };
    const list = [...st.ranks].filter(([, r]) => r.service === s.id);
    out.count = list.length;
    if (members) {
      out.members = list.map(([a, r]) => ({ address: a, nick: nick(a), rank: r.rank, name: RANK_NAMES[r.rank], roman: RANK_ROMAN[r.rank], title: titleOf(s, r.rank), level: r.level, since: r.since }))
        .sort((x, y) => x.rank - y.rank || y.level - x.level || (x.address < y.address ? -1 : 1));
    }
    return out;
  }

  servicesView({ status = null } = {}) {
    const list = [...this.finalRanks.services.values()].filter((s) => !status || s.status === status);
    const pending = [...this.pool.values()].filter((o) => isRankOp(o) && !this.finalRankIds.has(o.z) && this.stateOf(o.z) === 'accepted').map((o) => ({ z: o.z, op: o.op, text: this.describe(o) }));
    return {
      imperator: this.imperator, imperatorNick: this.imperator ? this.nickOf(this.imperator) : null,
      levels: LEVELS, names: RANK_NAMES,
      services: list.map((s) => this.serviceView(s, { members: false })).sort((a, b) => b.at - a.at),
      pending,
    };
  }

  // ───────────── voting ─────────────

  #receiveGov(o, from, src) {
    try {
      if (o.net !== this.net) bad('from another network');
      if (isProposal(o)) checkProposal(o, this.config.work, { dev: this.rules.dev });
      else checkBallot(o, this.config.work);
    } catch (e) {
      if (from) this.p2p.strike(from, e.message);
      this.log(`✗ rejected ${src}: ${e.message}`);
      return { status: 'invalid', error: e.message };
    }
    if (!this.loading && !this.asked.has(o.z)) {
      const problem = this.govProblem(o);
      if (problem) return { status: 'rejected', error: problem };
    }
    this.#admit(o, from);
    this.log(`${src}: ${this.describe(o)}`);
    return { status: 'ok' };
  }

  govProblem(o) {
    try {
      const now = Date.now();
      const props = this.#copyProposals(this.finalProposals);
      // First — what already waits for a seal (otherwise an author's second proposal would «sit» in the queue until the first one ends).
      for (const [id, q] of this.pool) if (isGovKind(q) && !this.finalGovIds.has(id)) { try { this.#applyGov(q, now, props); } catch { /* will not apply — does not get in the way */ } }
      this.#applyGov(o, now, props);
      return null;
    } catch (e) {
      return e.message;
    }
  }

  #copyProposals(m) {
    return new Map([...m].map(([z, r]) => [z, { ...r, votes: new Map(r.votes) }]));
  }

  // An address's own stake (how much it staked on any validators) and whether it is a validator key's address.
  #stakeOfAddress(address, stakes = stakesOf(this.final)) {
    let own = 0;
    let validator = false;
    for (const [pub, e] of stakes) {
      own += e.by.get(address) ?? 0;
      if (addressOf(pub) === address && e.total > 0) validator = true;
    }
    return { own, validator };
  }

  #applyGov(o, t, props) {
    const R = this.rules;
    // A proposal or vote that sat in the queue for over 10 min is no longer taken (conditions may have changed).
    if (o.time < t - GOV_TTL) bad('expired: sent more than 10 minutes ago');
    if (isProposal(o)) {
      const me = checkProposal(o, this.config.work, { dev: R.dev });
      if (props.has(o.z)) bad('this proposal already exists');
      const { own } = this.#stakeOfAddress(me);
      if (own < R.proposalMinStake) bad(`proposing needs ≥ ${xpc(R.proposalMinStake)} staked (you have ${xpc(own)})`);
      const open = [...props.values()].filter((r) => r.status === 'voting');
      if (open.some((r) => r.by === me)) bad('you already have an open proposal');
      if (open.length >= R.maxOpenProposals) bad('too many open proposals: wait for results');
      if (o.version !== null && o.version <= this.netVersion) bad(`the network is already on version ${this.netVersion}`);
      props.set(o.z, { p: o, by: me, endsAt: t + R.voteMs, votes: new Map(), status: 'voting', result: null, activateAt: null });
      return 'proposal';
    }
    const me = checkBallot(o, this.config.work);
    const r = props.get(o.proposal);
    if (!r) bad('no such proposal');
    if (r.status !== 'voting' || t >= r.endsAt) bad('voting has ended');
    const { own, validator } = this.#stakeOfAddress(me);
    if (!own && !validator) bad('only stakers and validators vote');
    r.votes.set(me, o.choice);
    return 'ballot';
  }

  // Results and activation — in the seal with time t (deterministic, by the stake before this seal).
  #govTick(t, props) {
    const R = this.rules;
    const decided = [];
    const activate = [];
    for (const [z, r] of [...props].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
      if (r.status === 'voting' && r.endsAt <= t) {
        const tl = tally(stakesOf(this.final), r.votes);
        const v = verdict(tl, R);
        const hasEffect = Object.keys(r.p.changes).length > 0 || r.p.version !== null;
        r.result = { ...tl, ...v };
        r.status = !v.pass ? 'rejected' : hasEffect ? 'passed' : 'accepted';
        r.activateAt = r.status === 'passed' ? t + R.activationDelayMs : null;
        decided.push(z);
      } else if (r.status === 'passed' && r.activateAt <= t) {
        r.status = 'active';
        activate.push(z);
      }
    }
    return { decided, activate };
  }

  govView() {
    const now = Date.now();
    const stakes = stakesOf(this.final);
    const list = [...this.finalProposals.values()].map((r) => {
      const tl = r.result ?? tally(stakes, r.votes);
      return {
        z: r.p.z, title: r.p.title, by: this.nameOf(r.by), changes: r.p.changes, version: r.p.version,
        status: r.status, endsAt: r.endsAt, activateAt: r.activateAt, leftMs: Math.max(0, r.endsAt - now),
        tally: { ...tl, ...verdict(tl, this.rules) },
        votes: [...r.votes].map(([a, c]) => ({ name: this.nameOf(a), choice: c, ...this.#stakeOfAddress(a, stakes) })),
      };
    });
    return { netVersion: this.netVersion, protocol: PROTOCOL_VERSION, outdated: this.outdated, rules: { quorumPct: this.rules.quorumPct, passFrac: this.rules.passFrac, voteMs: this.rules.voteMs, activationDelayMs: this.rules.activationDelayMs, proposalMinStake: this.rules.proposalMinStake }, proposals: list };
  }

  #evidenceCtx = (h) => {
    const validators = this.validatorsFor(h);
    return validators ? { net: this.net, validators } : null;
  };

  #receiveEvidence(ev, from, src) {
    let info;
    try {
      if (ev.net !== this.net) bad('evidence from another network');
      // From disk: seals are not loaded yet, the validator set for the evidence height may be unknown.
      // Take it as is — the seal will check the evidence fully when its turn comes.
      info = this.loading ? { voter: offenderOf(ev), h: evidenceHeight(ev) } : checkEvidence(ev, this.#evidenceCtx);
    } catch (e) {
      if (from) this.p2p.strike(from, e.message);
      this.log(`✗ rejected evidence ${src}: ${e.message}`);
      return { status: 'invalid', error: e.message };
    }
    if (this.isJailed(info.voter)) return { status: 'known' };
    if ([...this.pool.values()].some((o) => isEvidence(o) && offenderOf(o) === info.voter && !this.finalEvidence.has(o.z))) return { status: 'known' };
    const at = this.seals[info.h - 1]?.seal.time;
    if (!this.loading && at && at < Date.now() - 2 * this.rules.epochMs) return { status: 'rejected', error: 'the evidence is too old (older than 2 epochs)' };
    this.#admit(ev, from);
    this.log(`${src}: ${this.validatorName(info.voter)} ${ev.v === 2 ? 'proposed two different seals' : 'voted twice'} at height ${info.h}: the evidence goes into a seal`);
    return { status: 'ok' };
  }

  #receiveX(x, from, src) {
    const id = x.z;
    // A peer may be a few seals ahead — then for it the tokens have already «matured». We do not punish, we just do not take it;
    // if the X goes into a seal, we will ask for it again when we reach that height too.
    const unripe = !this.loading && !this.asked.has(id) && x && typeof x === 'object' && Array.isArray(x.moves) ? this.immature(x) : null;
    if (unripe) {
      if (!from) this.log(`⌛ ${src}: ${this.describe(x)} — ${unripe}`);
      return { status: 'rejected', error: unripe };
    }
    // A nick action that can no longer happen (the nick is taken, the seller sold to someone else…) — the whole X is not taken.
    const nickIssue = !this.loading && !this.asked.has(id) && x && typeof x === 'object' && x.nick && typeof x.nick === 'object' ? this.nickProblem(x) : null;
    if (nickIssue) {
      if (!from) this.log(`✗ ${src}: ${nickIssue}`);
      return { status: 'rejected', error: nickIssue };
    }
    if (!this.loading && !this.asked.has(id) && x && typeof x === 'object' && typeof x.from === 'string' && Array.isArray(x.moves) && typeof x.to === 'string') {
      let lim = null;
      try { lim = this.limitProblem(x, Date.now()); } catch { /* a damaged X — the check below rejects it */ }
      if (lim) {
        if (!from) this.log(`${src}: ${lim}`);
        return { status: 'rejected', error: lim };
      }
    }
    if (!this.loading && !this.asked.has(id) && x?.lock && Array.isArray(x.moves)) {
      const n = count(x.moves.flatMap((m) => (Array.isArray(m?.ranges) ? m.ranges : [])));
      if (n < this.rules.minDelegation) return { status: 'rejected', error: `a stake is at least ${xpc(this.rules.minDelegation)}` };
    }
    // Limit: no more than ratePerSec transfers per second from one address (protection from flooding the network).
    if (!this.loading && !this.asked.has(id) && typeof x?.from === 'string') {
      const now = Date.now();
      const key = x.from;
      const recent = (this.rate.get(key) ?? []).filter((t) => now - t < 1000);
      if (recent.length >= this.rules.ratePerSec) {
        this.rate.set(key, recent);
        if (!from) this.log(`${src}: too many transfers from one address (> ${this.rules.ratePerSec}/s)`);
        return { status: 'rejected', error: `too many transfers: at most ${this.rules.ratePerSec} per second from one address` };
      }
      recent.push(now);
      this.rate.set(key, recent);
      if (this.rate.size > 10_000) this.rate.delete(this.rate.keys().next().value);
    }
    try {
      this.lattice.add(x);
    } catch (e) {
      if (e.kind === 'duplicate') return { status: 'known' };
      if (e.kind === 'missing') {
        const need = this.#parentsOf(x).filter((p) => !this.lattice.xs.has(p));
        const unknown = need.filter((p) => !this.pool.has(p) && p !== this.net);
        if (unknown.length) return this.#addOrphan(x, from, src, unknown);
        this.#admit(x, from);
        this.#rebuild();
        const why = this.dead.get(id);
        this.log(why
          ? `${why === 'cancelled' ? '↩' : ''} ${src}: ${this.describe(x)} — builds on a ${why === 'cancelled' ? 'cancelled' : 'rejected'} action`
          : `${src}: ${this.describe(x)} — its parent is in conflict, waiting for a seal`);
        return { status: why ?? 'blocked' };
      }
      if (e.kind === 'conflict') {
        const lost = this.final.xs.has(e.existing);
        if (lost) this.dead.set(id, 'rejected');
        this.log(lost
          ? `${src}: ${this.describe(x)} — conflicts with a sealed action, rejected`
          : `conflict ${src}: ${this.describe(x)} — ${e.message}`);
        this.#admit(x, from);
        return { status: lost ? 'rejected' : 'conflict', error: e.message };
      }
      if (from) this.p2p.strike(from, e.message);
      this.log(`✗ rejected ${src}: ${e.message}`);
      return { status: 'invalid', error: e.message };
    }
    const hold = x.hold ? ` · undo window ${Math.round(x.hold / 1000)} s` : ' · instant';
    this.log(`✕ ${this.describe(x)}${hold}  (${src})`);
    this.#admit(x, from);
    return { status: 'ok' };
  }

  #receiveUndo(u, from, src) {
    try {
      checkUndo(u, this.config.work);
      if (u.net !== this.net) bad('undo from another network');
    } catch (e) {
      if (from) this.p2p.strike(from, e.message);
      this.log(`✗ rejected undo ${src}: ${e.message}`);
      return { status: 'invalid', error: e.message };
    }
    const target = this.pool.get(u.target);
    if (!target) return this.#addOrphan(u, from, src, [u.target]);
    const refuse = (msg, status = 'rejected') => {
      this.log(`↩✗ ${src}: not undone ${this.describe(target)} — ${msg}`);
      return { status, error: msg };
    };
    if (isUndo(target) || target.from !== u.from) {
      if (from) this.p2p.strike(from, 'foreign undo');
      return refuse('you can undo only your own transfer', 'invalid');
    }
    if (target.hold === 0) return refuse('the sender chose an instant transfer (hold = 0): it cannot be undone');
    if (this.final.xs.has(target.z)) return refuse('too late: the transfer is already sealed');
    if (this.undoByTarget.has(target.z)) return { status: 'known' };
    // From a user — strictly; from a peer we always take it (it may be needed for a seal),
    // but «in time or not» is decided by when we first saw it.
    if (!from && !this.loading && Date.now() > this.deadline(target)) return refuse('the undo window has closed');

    const before = new Map(this.dead);
    this.#admit(u, from);
    this.#rebuild();
    if (!this.#onTime(u)) {
      this.log(`↩⌛ ${src}: undo of ${this.describe(target)} came after the window`);
      return { status: 'rejected', error: 'arrived after the window' };
    }
    const cascade = [...this.dead].filter(([id, why]) => why === 'cancelled' && id !== target.z && !before.has(id)).length;
    this.log(`↩ ${src}: undone ${this.describe(target)}${cascade ? ` + ${cascade} actions built on it` : ''}`);
    return { status: 'ok', cascade };
  }

  #admit(o, from) {
    this.pool.set(o.z, o);
    this.asked.delete(o.z); // here now: these two lists hold only what is on its way
    this.invited.delete(o.z);
    if (!this.firstSeen.has(o.z)) this.firstSeen.set(o.z, Date.now());
    if (this.store && !this.loading) this.store.appendPool(o, this.firstSeen.get(o.z));
    if (isUndo(o) && !this.undoByTarget.has(o.target)) this.undoByTarget.set(o.target, o);
    this.#save();
    this.p2p.broadcast({ t: 'X', x: o }, from);
    this.#wake(o.z);
    this.emit('x', o.z);
  }

  requestX(ids) {
    const now = Date.now();
    const want = [];
    // What a seal needs may be here already, waiting for a parent. Then the parent is what we ask for — and take as asked:
    // the limits for uninvited transfers do not hold for it.
    const need = new Set(ids);
    for (const id of need) { // grows while we go: a parent may be waiting too
      if (need.size >= MAX_IDS) break;
      for (const p of this.orphans.get(id)?.waiting ?? []) need.add(p);
    }
    for (const id of need) {
      if (this.pool.has(id)) continue;
      const last = Math.max(this.asked.get(id) ?? 0, this.invited.get(id) ?? 0); // a peer that offered it was asked already
      if (now - last > 2000) { if (!this.orphans.has(id)) want.push(id); this.asked.set(id, now); } else if (!this.asked.has(id)) this.asked.set(id, last);
    }
    while (this.asked.size > MAX_ASKED) this.asked.delete(this.asked.keys().next().value);
    if (!want.length) return;
    this.p2p.broadcast({ t: 'GET', ids: want.slice(0, MAX_IDS) });
  }

  // ───────────── orphans ─────────────

  #addOrphan(o, from, src, unknown) {
    if (this.orphans.size >= MAX_ORPHANS) this.orphans.delete(this.orphans.keys().next().value);
    this.orphans.set(o.z, { x: o, from: from?.id ?? null, waiting: new Set(unknown), t: Date.now() });
    this.log(`orphan ${src}: ${isUndo(o) ? 'undo of an unknown transfer' : this.describe(o)} — waiting for parents: ${unknown.length}`);
    const ask = { t: 'GET', ids: unknown };
    if (from && !from.dropped) this.p2p.send(from, ask);
    else this.p2p.broadcast(ask);
    return { status: 'orphan' };
  }

  #wake(id) {
    for (const [oid, o] of this.orphans) {
      if (!o.waiting.delete(id) || o.waiting.size > 0) continue;
      this.orphans.delete(oid);
      this.log('orphan got its parents');
      this.receive(o.x, o.from ? this.p2p.peers.get(o.from) ?? null : null, 'orphan');
    }
  }

  // Incident 2026-11-30: on loading, a transfer that spends a reward (a mint of a seal below the checkpoint) is read
  // before the seals and waits as an orphan; nothing woke it, the load stopped one seal short, and the node then sealed
  // a different seal at that height. Objects a seal of our own journal names are checked again here — by now their
  // parents are final. Several passes: a parent may itself be an orphan named by the same seal.
  #adoptOrphans(ids) {
    for (let pass = 0; pass < 8; pass++) {
      let moved = false;
      for (const id of ids) {
        if (this.pool.has(id)) continue;
        const o = this.orphans.get(id);
        if (!o) continue;
        this.orphans.delete(id);
        this.receive(o.x, null, 'disk');
        if (this.pool.has(id)) moved = true;
      }
      if (!moved) break;
    }
  }

  #expireOrphans() {
    const now = Date.now();
    for (const [id, o] of this.orphans) {
      if (now - o.t > ORPHAN_TTL) {
        this.orphans.delete(id);
        this.log(`orphan ${id.slice(0, 8)} never got its parents: removed`);
      }
    }
  }

  // ───────────── seals ─────────────

  // Whether an X tries to transfer to others tokens that are still «maturing» after unlocking.
  immature(x, L = this.lattice) {
    if (x.to === senderOf(x)) return null; // to oneself (e.g. stake again) — allowed
    const now = Date.now();
    const U = this.rules.unbondMs;
    for (const m of x.moves) {
      const p = m && typeof m === 'object' ? L.xs.get(m.parent) : null;
      if (!p || !unbondingFrom(L, p)) continue;
      const at = this.sealTimeOf(p.z);
      if (at === null) return `tokens ${fmt(m.ranges)} were just unstaked: they wait for a seal and then ${fmtDuration(U)}`;
      if (at + U > now) return `tokens ${fmt(m.ranges)} are still unbonding: ${fmtDuration(Math.ceil((at + U - now) / 1000) * 1000)}`;
    }
    return null;
  }

  // What the wallet sees: where the tokens of an address lie and what can be done with them.
  accountView(address) {
    const now = Date.now();
    const U = this.rules.unbondMs;
    return this.lattice.unspent(address).map((u) => {
      const p = this.lattice.xs.get(u.parent);
      const final = this.final.xs.has(u.parent);
      const at = this.sealTimeOf(u.parent);
      const maturing = Boolean(unbondingFrom(this.lattice, p)) && (at === null || at + U > now);
      return {
        ...u,
        final,
        from: p.genesis ? 'genesis' : p.mint ? `reward for seal #${p.h}` : this.nameOf(senderOf(p)),
        left: final || p.genesis || p.mint ? 0 : Math.max(0, this.deadline(p) - now),
        maturing,
        maturesIn: maturing ? (at === null ? U : at + U - now) : 0, // ms
      };
    });
  }

  // What can be sealed now: evidence of offences, timely undos, transfers whose window has passed.
  // Audit 2026-12 (C-2): the limit holds for EVERY kind. Before, only transfers counted: with more than MAX_SEAL_XS
  // other actions waiting (randomness records cost only work, from any new key) every proposal broke the seal size rule,
  // nobody could propose a valid seal and the network stopped.
  sealCandidates(limit = 500) {
    const now = Date.now();
    const out = [];
    for (const [id, o] of this.pool) {
      if (out.length >= limit) break;
      if (isEvidence(o) && !this.finalEvidence.has(id) && !this.isJailed(offenderOf(o), now)) out.push(id);
    }
    // Profiles: one per account per seal.
    {
      const seen = new Set();
      for (const [id, o] of this.pool) {
        if (out.length >= limit) break;
        if (!isProfile(o) || this.finalProfileIds.has(id)) continue;
        const owner = addressOf(o.from);
        const cur = this.finalProfiles.get(owner);
        if (seen.has(owner) || (cur && o.n <= cur.n)) continue;
        if (this.msgProfileProblem(o, owner, this.finalNickOf, this.finalTokens)) continue;
        seen.add(owner);
        out.push(id);
      }
    }
    // Voting: proposals and votes (checked in turn on a copy of the state).
    {
      const props = this.#copyProposals(this.finalProposals);
      for (const [id, o] of this.pool) {
        if (out.length >= limit) break;
        if (!isGovKind(o) || this.finalGovIds.has(id)) continue;
        try { this.#applyGov(o, now, props); } catch { continue; }
        out.push(id);
      }
    }
    // Guardians: settings, recovery requests, cancels — one per account per seal.
    {
      const guards = new Map(this.finalGuards);
      const recovers = new Map(this.finalRecovers);
      const seen = new Set();
      for (const [id, o] of this.pool) {
        if (out.length >= limit) break;
        if (!isGuardKind(o) || this.finalGuardIds.has(id)) continue;
        const who = isRecover(o) ? o.account : addressOf(o.from);
        if (seen.has(who)) continue;
        try { this.#applyGuardKind(o, now, guards, recovers); } catch { continue; }
        seen.add(who);
        out.push(id);
      }
    }
    // Services and ranks: in turn on a copy of the state.
    if (this.imperator) {
      const st = copyRanks(this.finalRanks);
      const ctx = this.#rankCtx();
      for (const [id, o] of this.pool) {
        if (out.length >= limit) break;
        if (!isRankOp(o) || this.finalRankIds.has(id)) continue;
        try { applyRank(o, now, st, ctx); } catch { continue; }
        out.push(id);
      }
    }
    // Escrow deals: in turn on a copy of the state. Opening burns the buyer's XPC — so their transfers wait for the next seal.
    const escrowPayers = new Set();
    {
      let L2 = null, lines = 0;
      const st = copyEscrows(this.finalEscrows);
      for (const [id, o] of this.pool) {
        if (out.length >= limit) break;
        if (!isEscrow(o) || this.finalEscrowIds.has(id)) continue;
        L2 ??= this.final.clone();
        const ctx = { L: L2, maturing: (pid) => this.#maturingAt(L2, pid, now), work: this.config.work, payouts: [], netVersion: this.netVersion };
        const b = burnerOf(o, st);
        try { applyEscrow(o, now, st, ctx); } catch { continue; }
        if (lines > 0 && lines + ctx.payouts.length > PAYOUTS_PER_KIND) break; // the copies already hold this action: stop here
        lines += ctx.payouts.length;
        if (b) escrowPayers.add(b.who);
        out.push(id);
      }
    }
    // Tokens: in turn on a copy. Creation burns the fee from XPC — that account's transfers wait for the next seal.
    {
      let L3 = null, lines = 0;
      const st = copyTokens(this.finalTokens);
      for (const [id, o] of this.pool) {
        if (out.length >= limit) break;
        if (!isTokenOp(o) || this.finalTokenIds.has(id)) continue;
        L3 ??= this.final.clone();
        const ctx = this.#tokenCtx(L3, now, undefined, []);
        try { applyToken(o, now, st, ctx); } catch { continue; }
        if (lines > 0 && lines + ctx.payouts.length > PAYOUTS_PER_KIND) break;
        lines += ctx.payouts.length;
        if (o.op === 'create' || o.op === 'launch' || o.op === 'buy' || (o.op === 'swap' && o.a.give === 'XPC') || (o.op === 'offer' && o.a.give === 'XPC') || (o.op === 'take' && offersOf(st).get(o.a.id)?.want === 'XPC')) escrowPayers.add(addressOf(o.from));
        out.push(id);
      }
    }
    // Fair randomness: records and reveals.
    {
      const st = new Map(this.finalRands);
      const ctx = this.#randCtx(this.seals.length + 1);
      for (const [id, o] of this.pool) {
        if (out.length >= limit) break;
        if (!isRandOp(o) || this.finalRandIds.has(id)) continue;
        try { applyRand(o, now, st, ctx); } catch { continue; }
        out.push(id);
      }
    }
    // Nick actions in X: applied in turn on a copy of the state; new nicks — no more than perSeal per seal.
    const nicks = new Map(this.finalNicks);
    const nickOf = new Map(this.finalNickOf);
    let claims = 0;
    for (const [t, u] of this.undoByTarget) {
      if (out.length >= limit) break;
      if (this.finalUndos.has(u.z) || this.final.xs.has(t) || this.finalCancelled.has(t) || !this.#onTime(u)) continue;
      out.push(u.z);
    }
    const inc = new Set();
    const sentHere = new Map(); // address → how much was already taken into this seal by transfers to others (for the limit)
    for (const id of this.lattice.order) {
      if (out.length >= limit) break;
      if (this.final.xs.has(id)) continue;
      const x = this.lattice.xs.get(id);
      if (now < this.deadline(x) + SKEW) continue; // still in the window (+ margin so an undo has time to spread)
      if (this.immature(x)) continue;
      // Proceeds from a nick sale (the seal takes the fee from them) can be spent from the next seal.
      if (x.moves.some((m) => inc.has(m.parent) && this.lattice.xs.get(m.parent)?.nick?.op === 'buy')) continue;
      if (this.#parentsOf(x).every((p) => this.final.xs.has(p) || inc.has(p))) {
        const snd = senderOf(x);
        if (snd && escrowPayers.has(snd)) continue;
        if (snd && x.to !== snd && this.limitProblem(x, now, this.finalGuards, this.finalOut, sentHere.get(snd) ?? 0)) continue;
        if (x.nick) {
          if (x.nick.op === 'claim' && claims >= this.nickRules.perSeal) continue; // the rest — in the next seals
          const tn = new Map(nicks);
          const to = new Map(nickOf);
          try { this.#applyNick(x, tn, to); } catch { continue; }
          for (const [k, v] of tn) nicks.set(k, v);
          for (const k of [...nicks.keys()]) if (!tn.has(k)) nicks.delete(k);
          for (const [k, v] of to) nickOf.set(k, v);
          for (const k of [...nickOf.keys()]) if (!to.has(k)) nickOf.delete(k);
          if (x.nick.op === 'claim') claims++;
        }
        if (snd && x.to !== snd) sentHere.set(snd, (sentHere.get(snd) ?? 0) + count(outputsOf(x)));
        inc.add(id);
        out.push(id);
      }
    }
    return out;
  }

  // Apply a seal on top of the final lattice — DETERMINISTICALLY (the same in all nodes).
  // Throws if something does not apply. Order: evidence → undos → X → reward and fee → epoch set.
  // All deadlines go by the seal time (seal.time) — it is in the content that > 2/3 of the stake votes for.
  // draft = true: the author is composing the seal — the reward is computed, not checked.
  #applySeal(seal, draft = false) {
    const h = seal.h;
    const t = seal.time;
    const R = this.rules;
    if (!Number.isSafeInteger(t) || t <= this.lastSealTime()) bad('the seal time is not later than the previous one');
    const L = this.final.clone();
    const cancelled = new Set(this.finalCancelled);
    const jailed = new Map(this.finalJailed);
    const profiles = new Map(this.finalProfiles);
    const nicks = new Map(this.finalNicks);
    const nickOf = new Map(this.finalNickOf);
    const guards = new Map(this.finalGuards);
    const recovers = new Map(this.finalRecovers);
    const props = this.#copyProposals(this.finalProposals);
    const ranks = copyRanks(this.finalRanks);
    const escrows = copyEscrows(this.finalEscrows);
    const tokens = copyTokens(this.finalTokens);
    const rands = new Map(this.finalRands);
    const payouts = [];
    // Transfers over a day: older than the window are dropped (deterministic — by the seal time).
    const out = new Map([...this.finalOut].map(([a, l]) => [a, l.filter((r) => r.t > t - R.limitWindowMs)]).filter(([, l]) => l.length));
    let nickClaims = 0;
    let fees = 0;
    const slashes = [];
    const matured = (x) => {
      const at = this.sealTimeOf(x.z);
      return at !== null && at + R.unbondMs <= t;
    };
    for (const id of seal.xs) {
      const o = this.pool.get(id);
      if (isEvidence(o)) {
        if (this.finalEvidence.has(id)) bad('the evidence is already sealed');
        const { voter } = checkEvidence(o, this.#evidenceCtx);
        if (this.isJailed(voter, t, jailed)) bad('this validator is already penalised');
        jailed.set(voter, t + R.jailMs);
        // Burn slashPct % of every stake on the offender and of every unlocking that is still «maturing».
        let burned = 0;
        for (const xid of [...L.order]) {
          const x = L.xs.get(xid);
          if (x.lock !== voter && !(unbondingFrom(L, x) === voter && !matured(x))) continue;
          const rest = subtract(outputsOf(x), L.spentOf(xid));
          const k = Math.ceil((count(rest) * R.slashPct) / 100);
          if (!k) continue;
          L.burn(xid, topTokens(rest, k), id);
          burned += k;
        }
        slashes.push({ voter, burned });
      } else if (isGovKind(o)) {
        if (this.finalGovIds.has(id)) bad('already sealed');
        this.#applyGov(o, t, props);
      } else if (isRankOp(o)) {
        if (this.finalRankIds.has(id)) bad('already sealed');
        if (!this.imperator) bad('services and ranks are off in this network');
        applyRank(o, t, ranks, this.#rankCtx(nickOf));
      } else if (isTokenOp(o)) {
        if (this.finalTokenIds.has(id)) bad('already sealed');
        applyToken(o, t, tokens, { L, maturing: (pid) => { const p = L.xs.get(pid); return Boolean(p && unbondingFrom(L, p) && !matured(p)); }, work: this.config.work, nickOf, fee: R.tokenFee ?? 0, feeAddress: this.feeAddress, payouts, netVersion: this.netVersion, deposits: this.#deposits(R) });
      } else if (isRandOp(o)) {
        if (this.finalRandIds.has(id)) bad('already sealed');
        applyRand(o, t, rands, this.#randCtx(h));
      } else if (isEscrow(o)) {
        if (this.finalEscrowIds.has(id)) bad('already sealed');
        applyEscrow(o, t, escrows, { L, maturing: (pid) => { const p = L.xs.get(pid); return Boolean(p && unbondingFrom(L, p) && !matured(p)); }, work: this.config.work, payouts, netVersion: this.netVersion });
      } else if (isGuardKind(o)) {
        if (this.finalGuardIds.has(id)) bad('already sealed');
        this.#applyGuardKind(o, t, guards, recovers);
      } else if (isProfile(o)) {
        if (this.finalProfileIds.has(id)) bad('the profile is already sealed');
        const owner = checkProfile(o, this.config.work);
        const cur = profiles.get(owner);
        if (cur && o.n <= cur.n) bad('old profile version');
        if (o.commission !== null && o.commission > R.maxCommission) bad(`validator commission is 0 to ${R.maxCommission} %`);
        { const mp = this.msgProfileProblem(o, owner, nickOf, tokens); if (mp) bad(mp); }
        profiles.set(owner, o);
      } else if (isUndo(o)) {
        const tg = this.pool.get(o.target);
        if (this.finalUndos.has(id)) bad('the undo is already sealed');
        if (isUndo(tg) || tg.from !== o.from || tg.hold === 0) bad('invalid undo');
        if (L.xs.has(o.target)) bad('undo of a transfer that is already sealed');
        if (cancelled.has(o.target)) bad('the transfer is already undone');
        cancelled.add(o.target);
      } else {
        if (cancelled.has(id)) bad(`transfer ${this.describe(o)} was undone`);
        if (o.to !== senderOf(o)) {
          for (const m of o.moves) {
            const p = L.xs.get(m.parent);
            if (p && unbondingFrom(L, p) && !matured(p)) bad(`tokens ${fmt(m.ranges)} are still unbonding`);
          }
        }
        if (o.lock && count(outputsOf(o)) < R.minDelegation) bad(`a stake is at least ${xpc(R.minDelegation)}`);
        // Daily limit: above it — only with a guardian's second signature.
        const lim = this.limitProblem(o, t, guards, out);
        if (lim) bad(lim);
        const sender = senderOf(o);
        if (o.to !== sender && this.guardOf(sender, t, guards)?.limit != null) out.set(sender, [...(out.get(sender) ?? []), { t, n: count(outputsOf(o)) }]);
        L.add(o);
        // A nick moves together with tokens: if the nick fails, the whole seal does not apply (the author should not have proposed it).
        if (o.nick) {
          const kind = this.#applyNick(o, nicks, nickOf, t);
          if (kind === 'claim' && ++nickClaims > this.nickRules.perSeal) {
            bad(`too many new nicks in one seal (at most ${this.nickRules.perSeal})`);
          }
          // Network fee on a sale: taken from the seller's proceeds (the largest numbers of this X)
          // and the same number of new numbers is minted to the network wallet — together with the reward.
          if (kind === 'buy') {
            const fee = Math.floor((o.nick.price * R.nickSalePermille) / 1000);
            if (fee > 0) {
              L.burn(o.z, topTokens(subtract(outputsOf(o), L.spentOf(o.z)), fee), o.z);
              fees += fee;
            }
          }
        }
      }
    }
    // Reward: for the time since the previous seal (no more than maxRewardGapMs), at the current year's rate.
    // The author gets its commission (chosen for this epoch), the rest — those who staked on it.
    const e = this.epochOf(h);
    const v = draft ? seal.v : seal.mint.v;
    const amount = rewardFor(R, this.lastSealTime(), t, this.finalMinted);
    const outs = rewardOuts(this.final, { validator: v, amount, commission: this.commissionFor(v, e), startId: this.final.maxToken + 1, maxLines: MAX_REWARD_LINES });
    if (fees > 0) {
      const start = this.final.maxToken + 1 + amount;
      outs.push({ to: this.feeAddress, ranges: [[start, start + fees - 1]] });
    }
    // A recovery whose delay has passed and which the owner did not cancel: all free tokens of the account (not staked
    // and not still being unlocked) move to the new address — just like the fee: burn and mint the same amount.
    // The nick moves too. Order — by address (the same in all nodes).
    // Everything the chain pays by itself at this time shares MAX_DUE_LINES lines; what does not fit stays due (C-3).
    const recs = [];
    let due = MAX_DUE_LINES;
    let next0 = this.final.maxToken + 1 + amount + fees;
    for (const [acc, rec] of [...recovers].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
      if (rec.at > t) continue;
      if (due <= 0) break;
      let moved = 0;
      for (const u of L.unspent(acc)) {
        const p = L.xs.get(u.parent);
        if (u.lock || (unbondingFrom(L, p) && !matured(p))) continue;
        L.burn(u.parent, u.ranges, rec.r.z);
        moved += count(u.ranges);
      }
      recovers.delete(acc);
      const nick = nickOf.get(acc);
      if (nick && !nickOf.has(rec.r.to)) { nicks.set(nick, rec.r.to); nickOf.delete(acc); nickOf.set(rec.r.to, nick); XNode.bumpNick(nicks, nick); }
      if (moved > 0) {
        outs.push({ to: rec.r.to, ranges: [[next0, next0 + moved - 1]] });
        next0 += moved;
        due--;
      }
      recs.push({ account: acc, to: rec.r.to, moved, nick: nick && nickOf.get(rec.r.to) === nick ? nick : null });
    }
    // Shared payments whose time ran out: every payment goes back (open protocol).
    const acted = payouts.length;
    if (this.netVersion >= CAPS_VERSION) expireSplits(tokens, t, payouts, due);
    // Hash locks whose time ran out: the XPC go back to the payer (protocol 4).
    if (this.netVersion >= LOCK_VERSION) expireLocks(escrows, t, payouts, due - (payouts.length - acted));
    // Swap offers whose time ran out: what they lock goes back to the maker (protocol 5).
    if (this.netVersion >= OFFER_EXPIRY_VERSION) expireOffers(tokens, t, payouts, due - (payouts.length - acted));
    // Escrow payouts (release / refund): new numbers to the recipient — also at the end, counted in rec.
    for (const p of payouts) {
      outs.push({ to: p.to, ranges: [[next0, next0 + p.amount - 1]] });
      next0 += p.amount;
    }
    const mint = { v, outs, fee: fees, rec: recs.filter((r) => r.moved > 0).length + payouts.length };
    if (!draft && canon(mint) !== canon(seal.mint)) bad('the reward or commission does not follow the rules');
    mint.outs.forEach((o, i) => L.mint(makeMint(this.net, h, i, o.to, o.ranges)));
    // The next epoch's set — in the first seal whose time crossed the epoch boundary.
    let next = null;
    let benched = [];
    let comm = null;
    if (this.epochDue(t)) {
      const st = this.missesInEpoch(h, { ...seal, mint });
      benched = this.benchedOf(st);
      const out = new Set([...[...jailed].filter(([p]) => this.isJailed(p, t, jailed)).map(([p]) => p), ...benched]);
      next = nextSet(L, { minStake: R.minStake, fallback: this.validatorsFor(h), exclude: out, capPct: R.capPct, capFrom: R.capFrom });
      // Commissions for the new epoch — from the validators' profiles (the validator key's address) at this moment.
      comm = new Map(next.map((x) => [x.pub, profiles.get(addressOf(x.pub))?.commission ?? R.defaultCommission]));
    }
    const gov = this.#govTick(t, props);
    return { L, cancelled, jailed, slashes, next, benched, comm, profiles, nicks, nickOf, guards, recovers, out, recs, props, ranks, escrows, tokens, rands, payouts, gov, mint, reward: amount, fees, claims: nickClaims };
  }

  // For the seal author: the reward (and the sales fee) and, if it is time, the next epoch's set.
  draftSeal({ h, r, xs, v, time }) {
    const { mint, next } = this.#applySeal({ h, r, xs, v, time }, true);
    return { mint, next };
  }

  // Deterministic check of the seal content (the same in all nodes).
  checkSealContent(seal) {
    const missing = seal.xs.filter((id) => !this.pool.has(id));
    for (const id of seal.xs) {
      const o = this.pool.get(id);
      if (isUndo(o) && !this.pool.has(o.target)) missing.push(o.target);
    }
    if (missing.length) return { missing };
    try {
      const res = this.#applySeal(seal);
      if (canon(res.next) !== canon(seal.next)) bad(res.next ? 'the next epoch set does not match stake and rules' : 'the epoch has not ended: the set cannot change');
      return { ok: true, ...res };
    } catch (e) {
      return { error: e.message };
    }
  }

  // Voting policy (depends on the node's clock): we do not seal what is still in the undo window,
  // a seal «from the future», or an empty seal without need.
  votePolicy(seal, { locked = false } = {}) {
    const now = Date.now();
    if (seal.time > now + MAX_FUTURE) return 'the seal time is in the future';
    // A locked node votes for its content even with an old time (otherwise the network could get stuck after a long pause).
    if (!locked && seal.time < now - MAX_PAST) return `the seal time is ${Math.round((now - seal.time) / 60_000)} min in the past`;
    if (!seal.xs.length && !this.heartbeatDue(now + 3 * SKEW)) return 'an empty seal is not needed yet';
    for (const id of seal.xs) {
      const o = this.pool.get(id);
      if (isUndo(o)) {
        if (!this.#onTime(o, 2 * SKEW)) return 'the undo came after the window';
      } else if (now + SKEW < this.deadline(o)) {
        return `${this.describe(o)} is still in its undo window (${Math.ceil((this.deadline(o) - now) / 1000)} s)`;
      }
    }
    return null;
  }

  finalize(seal, votes) {
    const res = this.checkSealContent(seal);
    if (!res.ok) throw new Error(`seal #${seal.h} does not fit: ${res.error ?? 'objects missing'}`);
    // From here on the state changes step by step. If a step fails, the node must stop and load again from its journal
    // (p2p.mjs lets errors marked «fatal» through), never go on with half a seal.
    try { this.#commitSeal(seal, votes, res); } catch (e) { if (e && typeof e === 'object') e.fatal = true; throw e; }
  }

  #commitSeal(seal, votes, res) {
    this.final = res.L;
    this.finalCancelled = res.cancelled;
    this.finalJailed = res.jailed;
    this.finalProfiles = res.profiles;
    this.finalNicks = res.nicks;
    this.finalNickOf = res.nickOf;
    this.finalGuards = res.guards;
    this.finalRecovers = res.recovers;
    this.finalOut = res.out;
    for (const id of seal.xs) if (isGuardKind(this.pool.get(id))) this.finalGuardIds.add(id);
    for (const id of seal.xs) if (isGovKind(this.pool.get(id))) this.finalGovIds.add(id);
    this.finalProposals = res.props;
    this.finalRanks = res.ranks;
    for (const id of seal.xs) if (isRankOp(this.pool.get(id))) this.finalRankIds.add(id);
    this.finalEscrows = res.escrows;
    for (const id of seal.xs) if (isEscrow(this.pool.get(id))) this.finalEscrowIds.add(id);
    this.finalTokens = res.tokens;
    for (const id of seal.xs) if (isTokenOp(this.pool.get(id))) this.finalTokenIds.add(id);
    this.finalRands = res.rands;
    for (const id of seal.xs) if (isRandOp(this.pool.get(id))) this.finalRandIds.add(id);
    this.finalReissued += res.recs.reduce((s, r) => s + r.moved, 0) + res.payouts.reduce((s, p) => s + p.amount, 0);
    this.finalMinted += res.reward;
    this.finalFees += res.fees;
    this.finalNickFees += res.claims * this.rules.nickFee;
    for (const id of seal.xs) if (isProfile(this.pool.get(id))) this.finalProfileIds.add(id);
    for (const id of seal.xs) {
      const o = this.pool.get(id);
      if (isUndo(o)) this.finalUndos.add(id);
      if (isEvidence(o)) this.finalEvidence.add(id);
    }
    this.seals.push({ seal, votes });
    if (this.store && !this.loading) { this.sealPos[this.seals.length - 1] = this.store.appendSeal({ seal, votes }); this.#trimVotes(); }
    for (const id of seal.xs) this.sealOf.set(id, this.seals.length - 1);
    const mintIds = seal.mint.outs.map((o, i) => makeMint(this.net, seal.h, i, o.to, o.ranges).z);
    for (const id of mintIds) this.sealOf.set(id, this.seals.length - 1);
    this.lastFinalAt = Date.now();
    const changed = this.#rebuild();
    const kinds = { X: 0, undo: 0, ev: 0, pr: 0 };
    for (const id of seal.xs) { const o = this.pool.get(id); if (isUndo(o)) kinds.undo++; else if (isEvidence(o)) kinds.ev++; else if (isProfile(o)) kinds.pr++; else kinds.X++; }
    const set = this.validatorsFor(seal.h);
    const w = (votes ?? []).reduce((s, v) => s + (set.find((x) => x.pub === v.voter)?.weight ?? 0), 0); // votes = null: votes were dropped (non-archive node)
    const tw = set.reduce((s, v) => s + v.weight, 0);
    const parts = [`${kinds.X} X`, kinds.undo && `${kinds.undo} undos`, kinds.ev && `${kinds.ev} evidence`, kinds.pr && `${kinds.pr} profiles`].filter(Boolean).join(' + ');
    const gifts = seal.mint.outs.map((o) => `${this.nameOf(o.to)} ${xpc(count(o.ranges))}`).join(', ') || '—';
    this.log(`seal #${seal.h}: ${seal.xs.length ? parts : 'empty (heartbeat)'} · weight ${xpc(w, { ticker: false })}/${xpc(tw)} · by ${this.validatorName(seal.proposer)} · ${gifts}${res.fees ? ` (incl. sale fees ${xpc(res.fees)})` : ''}`);
    for (const z of res.gov.decided) {
      const r = this.finalProposals.get(z);
      const pct = (n) => (r.result.total ? Math.round((n * 100) / r.result.total) : 0);
      this.log(`RESULT «${r.p.title}»: yes ${pct(r.result.yes)}%, no ${pct(r.result.no)}%, abstain ${pct(r.result.abstain)}% of stake — ${r.status === 'rejected' ? (r.result.quorum ? 'not passed' : 'not passed: no quorum') : r.status === 'accepted' ? 'passed (poll)' : `passed, switches on in ${fmtDuration(this.rules.activationDelayMs)}`}`);
    }
    for (const z of res.gov.activate) {
      const r = this.finalProposals.get(z);
      const ch = Object.fromEntries(Object.entries(r.p.changes).filter(([k]) => CHANGEABLE[k]));
      this.rules = { ...this.rules, ...ch };
      if (r.p.version !== null) this.netVersion = Math.max(this.netVersion, r.p.version);
      this.log(`SWITCHED ON «${r.p.title}»${Object.keys(ch).length ? `: ${Object.entries(ch).map(([k, v]) => `${k} = ${v}`).join(', ')}` : ''}${r.p.version ? ` · the network is now on protocol version ${this.netVersion}` : ''}`);
      if (this.netVersion > PROTOCOL_VERSION && !this.outdated) {
        this.outdated = true;
        this.log(`the network moved to protocol version ${this.netVersion}, but this node knows only ${PROTOCOL_VERSION}: no more sealing or accepting seals. Update the node.`);
      }
    }
    for (const p of res.payouts) {
      if (p.kind === 'swap') { this.log(`SWAP ${p.id.slice(0, 8)}: ${xpc(p.amount)} → ${this.nameOf(p.to)}`); continue; }
      if (p.kind?.startsWith('launch-')) { this.log(`${this.tokenLabel(this.finalTokens.tokens.get(p.id)) ?? p.id.slice(0, 8)} ${p.kind.slice(7)}: ${xpc(p.amount)} → ${this.nameOf(p.to)}`); continue; }
      if (p.kind === 'token-fee') { this.log(`token creation fee ${this.finalTokens.tokens.get(p.id)?.symbol ?? p.id}: ${xpc(p.amount)} → network wallet`); continue; }
      if (p.kind) { this.log(`${p.kind} ${p.id.slice(0, 8)}: ${xpc(p.amount)} → ${this.nameOf(p.to)}`); continue; }
      const e = this.finalEscrows.get(p.id);
      this.log(`DEAL ${p.id.slice(0, 8)}: ${xpc(p.amount)} → ${this.nameOf(p.to)} (${e?.status === 'released' ? 'to the seller' : 'back to the buyer'})`);
    }
    for (const r of res.recs) this.log(`RECOVERY: ${this.nameOf(r.account)} → ${this.nameOf(r.to)} — moved ${xpc(r.moved)}${r.nick ? ` and nick @${r.nick}` : ''}`);
    for (const s of res.slashes) this.log(`PENALTY: ${this.validatorName(s.voter)} — burned ${xpc(s.burned)} of stake, out for ${fmtDuration(this.rules.jailMs)}`);
    for (const { id, why } of changed) {
      if (why === 'rejected') this.log(`the seal rejected: ${this.describe(this.pool.get(id))}`);
    }
    if (seal.next) {
      this.epochEnds.push(seal.h);
      const e = this.epochEnds.length;
      this.vsets.set(e, seal.next);
      this.vcomm.set(e, res.comm);
      this.epochStart = seal.time;
      const list = seal.next.map((v) => `${this.validatorName(v.pub)}:${xpc(v.weight, { ticker: false })} (${res.comm.get(v.pub)}%)`).join(', ');
      const bench = res.benched.filter((p) => !this.isJailed(p, seal.time)).map((p) => this.validatorName(p));
      this.log(`epoch ${e} (from seal #${seal.h + 1}, for ${fmtDuration(this.rules.epochMs)}): validators ${list}${bench.length ? ` · sitting out for downtime: ${bench.join(', ')}` : ''}`);
    }
    if (!this.loading) { clearTimeout(this.saveTimer); this.saveTimer = null; this.saveNow(); } // a seal goes to disk at once
    if (!this.loading && this.snapshots && this.seals.length - this.lastSnapAt >= SNAP_EVERY) this.snapshotNow();
    if (!this.loading && seal.next && this.keepRecentVotes !== null) this.compactNow();
    for (const id of mintIds) this.#wake(id);
    this.emit('final', seal);
  }

  #cancelledTargets() {
    const set = new Set(this.finalCancelled);
    for (const [t, u] of this.undoByTarget) {
      if (!this.final.xs.has(t) && (this.finalUndos.has(u.z) || this.#onTime(u))) set.add(t);
    }
    return set;
  }

  // Working lattice = final + all live X from the pool that can still be woven in.
  #rebuild() {
    const L = this.final.clone();
    const dead = new Map();
    for (const id of this.#cancelledTargets()) if (!L.xs.has(id)) dead.set(id, 'cancelled');
    let pending = [...this.pool.values()].filter((o) => !isUndo(o) && !isEvidence(o) && !isProfile(o) && !isGuardKind(o) && !isGovKind(o) && !isRankOp(o) && !isEscrow(o) && !isTokenOp(o) && !isRandOp(o) && !L.xs.has(o.z) && !dead.has(o.z));
    // Nicks in the working lattice: «first come». A transfer whose nick action is no longer possible is dropped entirely.
    let nicks = new Map(this.finalNicks);
    let nickOf = new Map(this.finalNickOf);
    for (let progress = true; progress && pending.length;) {
      progress = false;
      const next = [];
      for (const x of pending) {
        let tn = nicks;
        let to = nickOf;
        if (x.nick) {
          tn = new Map(nicks);
          to = new Map(nickOf);
          try { this.#applyNick(x, tn, to); } catch { dead.set(x.z, 'rejected'); continue; }
        }
        try {
          L.add(x);
          nicks = tn;
          nickOf = to;
          progress = true;
        } catch (e) {
          if (e.kind === 'missing') next.push(x);
          else if (e.kind !== 'conflict' || this.final.xs.has(e.existing) || this.finalEvidence.has(e.existing) || this.finalGuardIds.has(e.existing)) dead.set(x.z, 'rejected');
        }
      }
      pending = next;
    }
    // Whatever stands on an undone or dropped X shares its fate.
    for (let changed = true; changed;) {
      changed = false;
      for (const x of pending) {
        if (dead.has(x.z)) continue;
        const p = this.#parentsOf(x).find((q) => dead.has(q));
        if (p) { dead.set(x.z, dead.get(p)); changed = true; }
      }
    }
    const changed = [...dead].filter(([id, why]) => this.dead.get(id) !== why).map(([id, why]) => ({ id, why }));
    this.lattice = L;
    this.dead = dead;
    this.blocked = new Set(pending.filter((x) => !dead.has(x.z)).map((x) => x.z));
    return changed;
  }

  // ───────────── network ─────────────

  #onPeerUp(peer) {
    this.log(`connected to ${peer.name} (${peer.addr ?? peer.ip}) `);
    // What waits for a seal and what was sealed lately. Older objects are offered together with their seals (SEALGET).
    const since = this.seals.length - FRESH_SEALS;
    const ids = [...this.pool.keys()].filter((id) => (this.sealOf.get(id) ?? Infinity) >= since);
    for (let k = 0; k < ids.length; k += MAX_IDS) this.p2p.send(peer, { t: 'INV', ids: ids.slice(k, k + MAX_IDS) });
  }

  // Send a peer the objects it asked for, while it reads them and the budget allows.
  #give(peer) {
    if (!peer.wants?.size) return;
    for (const id of peer.wants) {
      if (peer.dropped || !this.p2p.room(peer)) return; // goes on when there is room (the event 'room')
      peer.wants.delete(id);
      const x = this.pool.get(id);
      if (!x) continue;
      const at = this.sealOf.get(id);
      if (!this.consensus.mayServe(peer, at === undefined || at >= this.seals.length - FRESH_SEALS)) continue;
      this.consensus.served(peer, this.p2p.send(peer, { t: 'X', x }));
    }
  }

  #onMessage(peer, m) {
    switch (m.t) {
      case 'X':
        this.receive(m.x, peer);
        return;
      case 'INV': {
        if (!Array.isArray(m.ids)) return this.p2p.strike(peer, 'bad INV');
        const now = Date.now();
        if (now - (peer.invSince ?? 0) >= 1000) { peer.invSince = now; peer.invs = 0; }
        if (++peer.invs > 20) return; // a full list is one message per 2000 objects
        const want = [...new Set(m.ids.slice(0, MAX_IDS))].filter((id) => isHash(id) && id !== this.net && !this.pool.has(id) && !this.orphans.has(id) && now - (this.invited.get(id) ?? 0) > 2000);
        if (want.length) {
          if (now - (peer.invLog ?? 0) > 10_000) { peer.invLog = now; this.log(`${peer.name ?? peer.id} has ${want.length} objects I lack: requesting`); }
          if (this.invited.size > 50_000) this.invited.clear();
          for (const id of want) this.invited.set(id, now);
          this.p2p.send(peer, { t: 'GET', ids: want });
        }
        return;
      }
      case 'GET': {
        if (!Array.isArray(m.ids)) return this.p2p.strike(peer, 'bad GET');
        peer.wants ??= new Set();
        for (const id of m.ids.slice(0, MAX_IDS)) { if (peer.wants.size >= MAX_WANTS) break; if (this.pool.has(id)) peer.wants.add(id); }
        this.#give(peer);
        return;
      }
      case 'REL': case 'RELGET': case 'RELPART': // signed releases between nodes (src/update.mjs)
        if (this.onRelease) this.onRelease(peer, m);
        return;
      default:
        this.p2p.strike(peer, `unknown message ${String(m.t).slice(0, 20)}`);
    }
  }

  // ───────────── disk ─────────────

  // Audit: before, the whole node file was rewritten after EVERY object (the more history, the slower —
  // a handy flooding target). Now — no more than once a second. If the node crashes, it catches up
  // the last second from peers (they have the seals and objects).
  #save() {
    if (!this.file || this.loading || this.saveTimer) return;
    this.saveTimer = setTimeout(() => { this.saveTimer = null; this.saveNow(); }, 1000);
    this.saveTimer.unref?.();
  }

  // Journals are written at once (src/store.mjs), so there is no separate «save everything» any more.
  saveNow() {}

  // A seal with votes: old votes are read from the journal.
  sealEntry(i) {
    const e = this.seals[i];
    if (!e) return null;
    if (!this.store || !this.sealPos[i] || (e.votes && e.seal.u !== undefined)) return e;
    const d = this.store.sealAt(this.sealPos[i]);
    return { seal: e.seal.u !== undefined ? e.seal : d.seal, votes: e.votes ?? d.votes ?? null };
  }

  // The same key text → one string in memory.
  #oneCopy(k) {
    if (typeof k !== 'string') return k;
    const have = this.keyCopies.get(k);
    if (have !== undefined) return have;
    if (this.keyCopies.size < 4096) this.keyCopies.set(k, k);
    return k;
  }

  // Seal i in its short form (already in the journal): no votes, no signature, shared key copies.
  #slim(i) {
    const e = this.seals[i];
    if (!e || !this.sealPos[i]) return;
    const { u, ...rest } = e.seal;
    rest.proposer = this.#oneCopy(rest.proposer);
    rest.mint = { ...rest.mint, v: this.#oneCopy(rest.mint.v) };
    this.seals[i] = { seal: rest, votes: null };
  }

  // From which height the node has the votes of all seals (below — only epoch-change seals). 1 — archive.
  votesFrom() {
    return this.keepRecentVotes === null ? 1 : Math.max(1, this.seals.length - this.keepRecentVotes + 1);
  }

  // State checkpoint (src/snapshot.mjs).
  snapshotNow() {
    if (!this.store) return null;
    this.#indexTo(this.seals.length); // before the checkpoint: an index that is ahead of it still works, one behind does not
    try {
      const r = writeSnapshot(this, this.store.snapPath);
      this.lastSnapAt = r.h;
      this.log(`checkpoint at seal #${r.h} (${Math.round(r.bytes / 1024)} KB)`);
      return r;
    } catch (e) { this.log(`checkpoint not written: ${e.message}`); return null; }
  }

  // The index of old seals (src/store.mjs) reaches seal n. A failure only means a slower start next time.
  #indexTo(n) {
    if (!this.store || !this.snapshots) return;
    try { this.store.extendIndex(n, (i) => this.seals[i].seal, (i) => this.sealPos[i]); }
    catch (e) { this.store.dropIndex(); this.log(`seal index not written: ${e.message}`); }
  }

  // What a start reads: the seals below the checkpoint from the index, then the journal from there on.
  *#storedSeals(idx) {
    if (idx) yield* idx.list;
    yield* this.store.seals(idx ? idx.end : 0);
  }

  stateDigest() { return stateDigest(this); }

  // Rewrite the seal journal: compress old lines, and for a non-archive node drop old votes.
  compactNow() {
    if (!this.store || !this.seals.length) return null;
    const n = this.seals.length;
    const recent = this.keepRecentVotes;
    const before = this.store.sizes[this.store.sealsPath] ?? (existsSync(this.store.sealsPath) ? statSync(this.store.sealsPath).size : null);
    const keep = (i, seal) => recent === null || seal.next !== null || i >= n - recent;
    const pos = this.store.compact(n, (i) => this.sealEntry(i), keep);
    this.sealPos = pos;
    if (this.lastSnapAt > 0 && this.lastSnapAt <= n) this.#indexTo(this.lastSnapAt);
    for (let i = 0; i < n; i++) if (!keep(i, this.seals[i].seal) && this.seals[i].votes) this.seals[i] = { seal: this.seals[i].seal, votes: null };
    const after = pos.length ? pos[pos.length - 1].off + pos[pos.length - 1].len + 1 : 0;
    this.log(`seal journal rewritten${before ? `: ${Math.round(before / 1048576)} → ${Math.round(after / 1048576)} MB` : ''}${recent === null ? '' : ` (votes kept for the last ${recent} seals and epoch changes)`}`);
    return { before, after };
  }

  #trimVotes() {
    const i = this.seals.length - 1 - this.keepVotes;
    if (i >= 0 && this.sealPos[i] && (this.seals[i].votes || this.seals[i].seal.u !== undefined)) this.#slim(i);
  }

  // Audit: dropped transfers and outdated profile versions stayed in memory forever. No seal refers
  // to them, so after 10 min they are cleaned up.
  #prune() {
    const old = Date.now() - 10 * 60_000;
    let n = 0;
    // The target of any undo is kept: without it a new node cannot check a seal with the undo (found 2026-11-25).
    const undoTargets = new Set([...this.pool.values()].filter(isUndo).map((u) => u.target));
    for (const [id, o] of this.pool) {
      if ((this.firstSeen.get(id) ?? 0) > old || undoTargets.has(id)) continue;
      const dropX = !isUndo(o) && !isEvidence(o) && !isProfile(o) && !isGuardKind(o) && !isGovKind(o) && !isRankOp(o) && !isEscrow(o) && !isTokenOp(o) && !isRandOp(o) && this.dead.get(id) === 'rejected' && !this.final.xs.has(id);
      const dropOther = (isProfile(o) || isGuardKind(o) || isGovKind(o) || isRankOp(o) || isEscrow(o) || isTokenOp(o) || isRandOp(o)) && !this.finalProfileIds.has(id) && !this.finalGuardIds.has(id) && !this.finalGovIds.has(id) && !this.finalRankIds.has(id) && !this.finalEscrowIds.has(id) && !this.finalTokenIds.has(id) && !this.finalRandIds.has(id) && (this.stateOf(id) !== 'accepted' || (isRankOp(o) && this.rankProblem(o) !== null) || (isEscrow(o) && this.escrowProblem(o) !== null) || (isTokenOp(o) && this.tokenProblem(o) !== null) || (isRandOp(o) && this.randProblem(o) !== null));
      if (dropX || dropOther) { this.pool.delete(id); this.firstSeen.delete(id); this.dead.delete(id); n++; }
    }
    if (n) { this.log(`removed ${n} rejected objects`); this.#save(); }
  }

  #load() {
    if (!this.file) return;
    if (this.store.hasLog()) return this.#loadLog();
    if (existsSync(this.file)) this.#loadLegacy();
  }

  // One seal from disk: full signature check — only for the latest ones (our own journals, written after checking).
  #applyStored(seal, votes, full) {
    const ctx = { net: this.net, validators: this.validatorsFor(seal.h) };
    checkSeal(seal, ctx);
    if (full) checkCertificate(seal, votes, ctx);
    if (seal.prev !== this.lastSealId()) bad('does not continue the chain of seals');
    this.#adoptOrphans(seal.xs);
    const res = this.checkSealContent(seal);
    if (!res.ok) bad(res.error ?? `${res.missing.length} objects missing`);
    this.finalize(seal, votes);
  }

  #loadLog() {
    this.loading = true;
    let stopped = null;
    const t0 = Date.now();
    try {
      // 1) Checkpoint: is it genuine (its seal h must be in the journal exactly like that).
      let snap = this.snapshots ? readSnapshot(this.store.snapPath, this.net) : null;
      let idx = snap ? this.store.readIndex(snap.h, { net: this.net, key: snap.seal, keyOf: sealKey, bodyOk: sealBodyOk }) : null;
      const idxWhy = idx?.error ?? null;
      if (idxWhy) idx = null;
      if (snap && !idx) {
        let k = 0, match = false;
        for (const r of this.store.seals()) {
          if (r.error) break;
          if (++k === snap.h) { match = sealKey(r.entry.seal) === snap.seal; break; }
        }
        if (!match) { this.loadWarning = 'the checkpoint does not match the journal: checking the whole history'; snap = null; }
      }
      // 2) Pool. Objects already final according to the checkpoint are put in without a repeat check (our own journal, written after checking).
      const trusted = snap ? finalIdsOf(snap) : null;
      for (const { text } of this.store.lines(this.store.poolPath)) {
        let r; try { r = JSON.parse(text); } catch { continue; }
        const o = r?.o;
        if (!o?.z || this.pool.has(o.z)) continue;
        if (r.s) this.firstSeen.set(o.z, r.s);
        if (trusted?.has(o.z)) {
          this.pool.set(o.z, o);
          if (!this.firstSeen.has(o.z)) this.firstSeen.set(o.z, 0);
          if (isUndo(o) && !this.undoByTarget.has(o.target)) this.undoByTarget.set(o.target, o);
          continue;
        }
        this.receive(o, null, 'disk');
      }
      // 3) Seals. Up to the checkpoint — only read; after it — applied with checks.
      let applied = 0;
      // holdTop: the highest seal of OUR chain in the journal that did not load (it continues the loaded chain).
      // Lines of another branch (prev does not follow) do not count.
      let holdTop = 0, tipKey = null, strays = 0;
      for (const r of this.#storedSeals(idx)) {
        if (stopped) {
          if (r.error) break;
          if (tipKey && r.entry?.seal?.prev === tipKey) { tipKey = sealKey(r.entry.seal); holdTop = r.entry.seal.h; }
          continue;
        }
        if (r.error) { stopped = r.error; break; }
        const { entry: e, off, len } = r;
        if (snap && this.seals.length < snap.h) {
          this.seals.push({ seal: e.seal, votes: null });
          const i = this.seals.length - 1;
          for (const id of e.seal.xs) this.sealOf.set(id, i);
          e.seal.mint.outs.forEach((o, j) => this.sealOf.set(makeMint(this.net, e.seal.h, j, o.to, o.ranges).z, i));
          this.sealPos[i] = { off, len };
          this.#slim(i);
          if (this.seals.length === snap.h) {
            try { restoreState(this, snap, (id) => this.pool.get(id)); this.lastSnapAt = snap.h; }
            catch (err) { stopped = `checkpoint: ${err.message}`; break; }
            // Incident 2026-12-07: the working lattice still held the pre-checkpoint state, so an X in the very first seal
            // after the checkpoint (spending rewards and an earlier X from below it) stayed an orphan and the load stopped.
            this.#rebuild();
            this.#adoptOrphans([...this.orphans.keys()]);
          }
          continue;
        }
        // A seal for a height we already have: a line of a branch this node once sealed by mistake (incident 2026-11-30).
        // Skip it — the journal gets rewritten without such lines below.
        if (e.seal && e.seal.h <= this.seals.length) { strays++; continue; }
        try { this.#applyStored(e.seal, e.votes, false); } catch (err) {
          stopped = `seal #${e.seal?.h}: ${err.message}`;
          if (e.seal?.prev === this.lastSealId()) { tipKey = sealKey(e.seal); holdTop = e.seal.h; }
          continue;
        }
        applied++;
        this.sealPos[this.seals.length - 1] = { off, len };
        this.#trimVotes();
      }
      // Votes of the latest seals — into memory (from disk).
      for (let i = Math.max(0, this.seals.length - this.keepVotes); i < this.seals.length; i++) {
        if (!this.seals[i].votes && this.sealPos[i]) this.seals[i] = { seal: this.seals[i].seal, votes: this.store.sealAt(this.sealPos[i]).votes ?? null };
      }
      this.#rebuild();
      // Our journal holds seals we could not load: we signed them already. Until peers bring them (with certificates),
      // this node signs nothing at those heights — signing something else there is what forks the chain.
      if (holdTop > this.seals.length) this.holdUntil = holdTop;
      this.strays = strays;
      if (stopped) this.loadWarning = `loading from disk stopped at ${stopped}: the rest comes from peers${this.holdUntil ? ` (not signing up to #${this.holdUntil}: my journal already has those seals)` : ''}`;
      this.loadSummary = `from journals in ${((Date.now() - t0) / 1000).toFixed(1)} s: objects ${this.pool.size}, seals ${this.seals.length}${snap ? ` (from checkpoint #${snap.h}${idx ? ' and its index' : ''}, applied ${applied})` : ''}${idxWhy ? ` · index thrown away: ${idxWhy}` : ''}${strays ? ` · skipped ${strays} lines of another branch` : ''}`;
    } finally {
      this.loading = false;
    }
    // Old uncompressed lines — rewrite once; a non-archive node also drops old votes.
    if (this.seals.length && ((!stopped && (this.store.plain > 0 || this.keepRecentVotes !== null)) || (this.strays && !this.holdUntil))) {
      try { const c = this.compactNow(); if (c) this.loadSummary += ` · journal ${Math.round((c.before ?? 0) / 1048576)} → ${Math.round(c.after / 1048576)} MB`; }
      catch (e) { this.loadWarning = `journal not rewritten: ${e.message}`; }
    }
    if (!stopped && this.lastSnapAt > 0 && this.store.idxSeals === null) this.#indexTo(this.lastSnapAt); // the first start with the index, or after a damaged one
    if (!stopped && this.snapshots && this.seals.length - this.lastSnapAt >= SNAP_EVERY) this.snapshotNow();
  }

  // Old format (one JSON) — load it and move it into journals.
  #loadLegacy() {
    let data;
    try { data = JSON.parse(readFileSync(this.file, 'utf8')); } catch (e) { return this.log(`the node file is damaged: ${e.message}`); }
    this.loading = true;
    let stopped = null;
    try {
      const seen = new Map(Array.isArray(data.seen) ? data.seen : []);
      for (const o of data.pool ?? []) {
        if (seen.has(o?.z)) this.firstSeen.set(o.z, seen.get(o.z));
        this.receive(o, null, 'disk');
      }
      for (const { seal, votes } of data.seals ?? []) {
        try { this.#applyStored(seal, votes, true); } catch (e) { stopped = `seal #${seal?.h}: ${e.message}`; break; }
      }
      this.#rebuild();
      if (stopped) this.loadWarning = `loading from disk stopped at ${stopped}: the rest comes from peers`;
    } finally {
      this.loading = false;
    }
    for (const [id, o] of this.pool) this.store.appendPool(o, this.firstSeen.get(id));
    this.seals.forEach((e, i) => { this.sealPos[i] = this.store.appendSeal(e); });
    for (let i = 0; i < this.seals.length - this.keepVotes; i++) this.#slim(i);
    renameSync(this.file, this.file + '.migrated');
    this.loadSummary = `moved to journals: objects ${this.pool.size}, seals ${this.seals.length}`;
  }
}
