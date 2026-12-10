// xchain · rules test without a network (November 2026): node test/chain.test.mjs
//   reward split in integers · compressed seal journal · double-proposal evidence · escrow deals
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Keypair, canon } from '../src/crypto.mjs';
import { split } from '../src/stake.mjs';
import { Store } from '../src/store.mjs';
import { makeSeal, makeVote, sealKey } from '../src/seal.mjs';
import { makeProposalEvidence, makeEvidence, checkEvidence, offenderOf } from '../src/evidence.mjs';
import { makeEscrowOp, applyEscrow, checkEscrowOp, emptyEscrows, copyEscrows, heldOf, ESCROW_TTL } from '../src/escrow.mjs';
import { Lattice } from '../src/lattice.mjs';
import { makeGenesis, checkX } from '../src/x.mjs';

const NET = 'a'.repeat(96);
const WORK = 4;
const kp = (n) => new Keypair(n, Buffer.alloc(32, n.charCodeAt(0) + n.length));
let pass = 0, fail = 0;
const yes = (name, cond, extra = '') => { if (cond) { pass++; console.log(`  ✓ ${name}`); } else { fail++; console.log(`  ✗ ${name}${extra ? ': ' + extra : ''}`); } };
const throws = (name, fn, why) => {
  try { fn(); fail++; console.log(`  ✗ ${name}: accepted, but should not be`); }
  catch (e) {
    if (why && !e.message.includes(why)) { fail++; console.log(`  ✗ ${name}: «${e.message}» (expected «${why}»)`); }
    else { pass++; console.log(`  ✓ ${name} — ${e.message}`); }
  }
};

// ───────────── rewards ─────────────
console.log('Rewards: integers');
{
  const r = split(1000, [{ to: 'b', share: 2 }, { to: 'a', share: 1 }]);
  yes('1000 split 2:1 → 667 and 333 (the remainder — to the largest remainder)', canon(r) === canon([{ to: 'a', n: 333 }, { to: 'b', n: 667 }]), canon(r));
  const r2 = split(10, [{ to: 'a', share: 1 }, { to: 'b', share: 1 }, { to: 'c', share: 1 }]);
  yes('10 between three equally → 4/3/3, a tie — by address', canon(r2) === canon([{ to: 'a', n: 4 }, { to: 'b', n: 3 }, { to: 'c', n: 3 }]), canon(r2));
  let exact = true, det = true;
  for (let k = 0; k < 2000; k++) {
    const amount = 1 + ((k * 7919) % 50000);
    const shares = Array.from({ length: 1 + (k % 6) }, (_, i) => ({ to: 'x' + i, share: 1 + ((k * 31 + i * 977) % 10_000_000) * 100 }));
    const s1 = split(amount, shares);
    if (s1.reduce((s, x) => s + x.n, 0) !== amount) exact = false;
    if (canon(s1) !== canon(split(amount, [...shares].reverse()))) det = false;
  }
  yes('2000 cases: the sum is always exactly amount', exact);
  yes('the order of recipients does not affect the result', det);
  const big = split(20_000_000_000, [{ to: 'a', share: 7 * 9_000_000_000_000 }, { to: 'b', share: 93 * 9_000_000_000_000 }]);
  yes('large numbers (over 2^53 in intermediate steps) — exact', big[0].n === 1_400_000_000 && big[1].n === 18_600_000_000, canon(big));
}

// ───────────── journal ─────────────
console.log('Seal journal: compression');
{
  const dir = mkdtempSync(join(tmpdir(), 'xstore-'));
  try {
    const v1 = kp('v1'), v2 = kp('v2');
    const mk = (h, prev) => {
      const mint = { v: v1.pub, outs: [{ to: v1.address, ranges: [[h * 10, h * 10 + 4]] }], fee: 0, rec: 0 };
      const seal = makeSeal(v1, { net: NET, h, prev, r: 0, xs: [], next: h % 3 === 0 ? [{ pub: v2.pub, weight: 5 }] : null, mint, time: 1000 + h });
      const key = sealKey(seal);
      return { seal, votes: [makeVote(v1, { net: NET, h, r: 0, kind: 'com', key }), makeVote(v2, { net: NET, h, r: 0, kind: 'com', key })] };
    };
    const entries = [];
    let prev = NET;
    for (let h = 1; h <= 7; h++) { const e = mk(h, prev); entries.push(e); prev = sealKey(e.seal); }
    const st = new Store(join(dir, 'node1.json'));
    const pos = entries.map((e) => st.appendSeal(e));
    const plainSize = entries.reduce((s, e) => s + JSON.stringify(e).length + 1, 0);
    yes(`smaller on disk: ${st.sizes[st.sealsPath]} bytes instead of ${plainSize}`, st.sizes[st.sealsPath] < plainSize * 0.62);
    yes('sealAt returns what was written', entries.every((e, i) => canon(st.sealAt(pos[i])) === canon(e)));
    st.close();
    const st2 = new Store(join(dir, 'node1.json'));
    const back = [...st2.seals()];
    yes('after a restart the journal reads the same', back.length === 7 && back.every((r, i) => canon(r.entry) === canon(entries[i])));
    // a string that itself starts with «~» is not confused with compression markers
    const odd = { seal: { ...entries[0].seal }, votes: null, note: '~k0 ~b ~~' };
    const p = st2.appendSeal(odd);
    yes('the string «~k0 ~b ~~» stays itself', st2.sealAt(p).note === '~k0 ~b ~~');
    // rewrite without archive: votes of only the last 2 and of epoch changes (h % 3 === 0)
    const all = [...entries, odd];
    const np = st2.compact(all.length, (i) => all[i], (i, s) => s.next !== null || i >= all.length - 2);
    const got = np.map((q) => st2.sealAt(q));
    yes('after compact the seals are the same', got.every((g, i) => canon(g.seal) === canon(all[i].seal)));
    yes('votes of old seals are removed', got[0].votes === null && got[1].votes === null && got[3].votes === null);
    yes('votes of epoch changes and the latest ones stay', got[2].votes?.length === 2 && got[5].votes?.length === 2 && got[6].votes?.length === 2);
    st2.close();
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

// ───────────── double proposal ─────────────
console.log('Double-proposal evidence');
{
  const v1 = kp('v1'), v2 = kp('v2');
  const set = [{ pub: v1.pub, weight: 1 }];
  const ctxFor = () => ({ net: NET, validators: set });
  const mint = { v: v1.pub, outs: [], fee: 0, rec: 0 };
  const a = makeSeal(v1, { net: NET, h: 5, prev: NET, r: 0, xs: [], mint, time: 1000 });
  const b = makeSeal(v1, { net: NET, h: 5, prev: NET, r: 0, xs: [], mint, time: 1001 });
  const ev = makeProposalEvidence(NET, a, b);
  let info = null;
  try { info = checkEvidence(ev, ctxFor); } catch (e) { info = { error: e.message }; }
  yes('two different seals of one author at (h, r) — the evidence is accepted', info?.voter === v1.pub && info.h === 5, JSON.stringify(info));
  yes('the offender is the seal author', offenderOf(ev) === v1.pub);
  throws('the same seal twice — not evidence', () => checkEvidence(makeProposalEvidence(NET, a, a), ctxFor), 'the same seal');
  const c = makeSeal(v1, { net: NET, h: 5, prev: NET, r: 1, xs: [], mint, time: 1002 });
  throws('different rounds — not an offence', () => checkEvidence(makeProposalEvidence(NET, a, c), ctxFor), 'different places');
  const forged = { ...b, time: 1005 };
  throws('a forged second seal is rejected', () => checkEvidence(makeProposalEvidence(NET, a, forged), ctxFor), 'seal z');
  const tamper = { ...ev, z: ev.z.replace(/^./, (x) => (x === '0' ? '1' : '0')) };
  throws('changed evidence is rejected', () => checkEvidence(tamper, ctxFor), 'evidence z');
  // the old kind (double vote) works as before
  const k1 = sealKey(a), k2 = sealKey(b);
  const vote = (key) => makeVote(v1, { net: NET, h: 5, r: 0, kind: 'pre', key });
  const ev1 = makeEvidence(NET, vote(k1), vote(k2));
  yes('double-vote evidence (v1) — as it was', checkEvidence(ev1, ctxFor).voter === v1.pub && offenderOf(ev1) === v1.pub);
  void v2;
}

// ───────────── escrow deals ─────────────
console.log('Escrow deals');
{
  const buyer = kp('buyer'), seller = kp('seller'), arb = kp('arbiter'), other = kp('other');
  const g = makeGenesis({ to: buyer.address, ranges: [[1, 1000]], time: 0 });
  let L = new Lattice(g, { work: WORK });
  let es = emptyEscrows();
  let t = 10_000_000;
  const op = (who, o, a, time = t) => makeEscrowOp(who, { net: NET, op: o, a, time }, WORK);
  const run = (o, at = t) => {
    const payouts = [];
    const L2 = L.clone(); const es2 = copyEscrows(es);
    const r = applyEscrow(o, at, es2, { L: L2, maturing: () => false, work: WORK, payouts });
    L = L2; es = es2;
    return { ...r, payouts };
  };
  const tryNo = (name, o, why, at = t) => throws(name, () => applyEscrow(o, at, copyEscrows(es), { L: L.clone(), maturing: () => false, work: WORK, payouts: [] }), why);
  const open = (amount, { arbiter = null, until = t + 86_400_000, memo = 'phone', quiet = null } = {}) => op(buyer, 'open', { to: seller.address, arbiter, amount, until, memo, quiet });

  throws('a deal with yourself', () => checkEscrowOp(op(buyer, 'open', { to: buyer.address, arbiter: null, amount: 1, until: t + 1000, memo: '', quiet: null }), WORK), 'with yourself');
  throws('the arbiter is not the seller', () => checkEscrowOp(op(buyer, 'open', { to: seller.address, arbiter: seller.address, amount: 1, until: t + 1000, memo: '', quiet: null }), WORK), 'arbiter');
  throws('deadline over a year', () => checkEscrowOp(op(buyer, 'open', { to: seller.address, arbiter: null, amount: 1, until: t + 400 * 86_400_000, memo: '', quiet: null }), WORK), 'deadline');
  tryNo('more than the free XPC there is', open(1001), 'not enough');

  const o1 = open(300, { arbiter: arb.address });
  const r1 = run(o1);
  yes('opened: 300 units burned from the buyer\'s account', r1.op === 'open' && L.balance(buyer.address).count === 700);
  yes('300 «in escrow»', heldOf(es) === 300 && es.get(o1.z).status === 'open');
  tryNo('the same deal twice', o1, 'already exists');
  t += 1000;
  tryNo('the seller does not release to itself', op(seller, 'release', { id: o1.z }), 'only the buyer or the arbiter');
  tryNo('an outsider does not refund', op(other, 'refund', { id: o1.z }), 'before the deadline');
  tryNo('the buyer does not take it back before the deadline', op(buyer, 'refund', { id: o1.z }), 'before the deadline');
  const rel = run(op(buyer, 'release', { id: o1.z }));
  yes('the buyer confirmed: 300 → to the seller', rel.payouts.length === 1 && rel.payouts[0].to === seller.address && rel.payouts[0].amount === 300);
  yes('the deal is closed, 0 in escrow', es.get(o1.z).status === 'released' && heldOf(es) === 0);
  tryNo('a closed deal cannot be closed again', op(arb, 'refund', { id: o1.z }), 'already closed');

  t += 1000;
  const o2 = open(100, { arbiter: arb.address });
  run(o2);
  t += 1000;
  const rf = run(op(arb, 'refund', { id: o2.z }));
  yes('the arbiter returned 100 to the buyer', rf.payouts[0].to === buyer.address && rf.payouts[0].amount === 100 && es.get(o2.z).by === arb.address);

  t += 1000;
  const o3 = open(50, { until: t + 5000 });
  run(o3);
  const late = t + 6000;
  const back = run(op(buyer, 'refund', { id: o3.z }, late), late);
  yes('after the deadline the buyer takes it back', back.payouts[0].to === buyer.address && es.get(o3.z).status === 'refunded');

  t += 10_000;
  const o4 = open(20);
  run(o4);
  t += 1000;
  const sr = run(op(seller, 'refund', { id: o4.z }));
  yes('the seller returns the money to the buyer', sr.payouts[0].to === buyer.address);

  const stale = open(5);
  tryNo('an action that waited over 10 min', stale, 'stale', t + ESCROW_TTL + 1);
  yes('money is never lost: 700 − 100 − 50 − 20 = 530 free with the buyer', L.balance(buyer.address).count === 530);

  console.log('Deals with stages (shop)');
  const H = 3600_000;
  t += 10_000;
  const s1 = open(40, { quiet: 2 * H, until: t + 10 * 86_400_000 });
  run(s1);
  tryNo('only the seller marks «shipped»', op(buyer, 'ship', { id: s1.z, note: '' }), 'only the seller');
  t += 1000;
  run(op(seller, 'ship', { id: s1.z, note: 'NP 2045' }));
  yes('the seller marked «shipped»', es.get(s1.z).stage === 'shipped' && es.get(s1.z).shipNote === 'NP 2045');
  t += 1000;
  tryNo('the money cannot be taken before the silence ends', op(seller, 'claim', { id: s1.z }), 'still has time');
  t += 2 * H;
  const c1 = run(op(seller, 'claim', { id: s1.z }));
  yes('the buyer was silent for 2 h — the seller took 40', c1.payouts[0]?.to === seller.address && c1.payouts[0].amount === 40 && es.get(s1.z).status === 'released');

  t += 1000;
  const s2 = open(30, { quiet: 2 * H, until: t + 3 * H, arbiter: arb.address });
  run(s2);
  t += 1000; run(op(seller, 'ship', { id: s2.z, note: '' }));
  t += 1000; run(op(buyer, 'dispute', { id: s2.z, note: 'did not arrive' }));
  t += 3 * H;
  tryNo('dispute: no automatic payout', op(seller, 'claim', { id: s2.z }), 'dispute');
  tryNo('the buyer does not refund shipped goods even after the deadline', op(buyer, 'refund', { id: s2.z }), 'open a dispute');
  const r2 = run(op(arb, 'refund', { id: s2.z }));
  yes('the arbiter settled the dispute: 30 back to the buyer', r2.payouts[0]?.to === buyer.address && r2.payouts[0].amount === 30);

  t += 1000;
  const s3 = open(10);
  run(s3);
  t += 1000; run(op(seller, 'ship', { id: s3.z, note: '' }));
  t += 100 * 86_400_000;
  tryNo('without silence (quiet = null) the seller does not take it', op(seller, 'claim', { id: s3.z }), 'no automatic payout');
  const r3 = run(op(buyer, 'release', { id: s3.z }));
  yes('the buyer confirmed receipt — 10 to the seller', r3.payouts[0]?.to === seller.address);
  throws('silence under an hour is refused', () => checkEscrowOp(open(5, { quiet: 60_000 }), WORK), 'silence');
  void checkX;
}

console.log(fail ? `\n✗ ${pass} passed, ${fail} failed` : `\n✓ ${pass} passed, 0 failed`);
process.exit(fail ? 1 : 0);
