// xchain · many payouts at one moment: node test/payouts.test.mjs
//   Audit 2026-12 (C-3): every reward, payout and refund is a line of the seal's mint, and a seal could hold 64 of them.
//   Above that nobody could make a valid seal: a queue of 65 deal payouts stopped the network while it waited, and
//   recoveries, hash locks or shared payments falling due together (the chain must pay them by itself) stopped it for good.
import { Keypair } from '../src/crypto.mjs';
import { makeGenesis, createX } from '../src/x.mjs';
import { makeEscrowOp } from '../src/escrow.mjs';
import { checkSeal, makeSeal, makeVote, sealKey, proposerFor } from '../src/seal.mjs';
import { rewardOuts } from '../src/stake.mjs';
import { count } from '../src/ranges.mjs';
import { XNode } from '../src/xnode.mjs';

let pass = 0, fail = 0;
const yes = (name, cond, extra = '') => { if (cond) { pass++; console.log(`  ✓ ${name}`); } else { fail++; console.log(`  ✗ ${name}${extra ? ': ' + extra : ''}`); } };
const WORK = 2;
const seed = (n) => { const b = Buffer.alloc(32, 77); b.writeUInt32BE(n); return b; };
const owner = new Keypair('pay-owner', seed(1)), val = new Keypair('pay-val', seed(2)), shop = new Keypair('pay-shop', seed(3));
const T0 = Date.now() - 600_000;
const net = () => {
  const genesis = makeGenesis({ to: owner.address, ranges: [[1, 10_000_000]], time: T0 });
  const node = new XNode({ id: 'pay', port: 0, config: { genesis, validators: [{ name: 'val', pub: val.pub }], work: WORK, rules: { dev: true, epochMs: 86_400_000 } }, file: null });
  node.logs = []; node.on('log', (m) => node.logs.push(m));
  return node;
};
// One seal the way a proposer makes it, checked the way every other node does. Returns the seal or throws.
const sealNext = (node, xs = node.sealCandidates(), time = Math.max(Date.now(), node.lastSealTime() + 1)) => {
  const h = node.seals.length + 1, r = 0, set = node.validatorsFor(h);
  const { mint, next } = node.draftSeal({ h, r, xs, v: val.pub, time });
  const seal = makeSeal(val, { net: node.net, h, prev: node.lastSealId(), r, xs, next, mint, time });
  checkSeal(seal, { net: node.net, validators: set });
  node.finalize(seal, [makeVote(val, { net: node.net, h, r, kind: 'com', key: sealKey(seal) })]);
  return seal;
};
const tries = (fn) => { try { return { v: fn() }; } catch (e) { return { why: e.message }; } };
const supply = (node) => node.seals.length && [...new Set([...node.final.xs.values()].map((x) => x.to))].reduce((s, a) => s + node.final.balance(a).count, 0);

console.log('100 deals paid out at once');
{
  const node = net();
  const op = (kp, o, a) => { const e = makeEscrowOp(kp, { net: node.net, op: o, a, time: Date.now() }, WORK + 4); const r = node.receive(e); if (r.status !== 'ok') throw new Error(`${o}: ${r.error}`); return e.z; };
  const ids = []; for (let i = 0; i < 100; i++) ids.push(op(owner, 'open', { to: shop.address, arbiter: null, amount: 10, until: Date.now() + 86_400_000, memo: `deal ${i}`, quiet: null }));
  let r = tries(() => sealNext(node));
  yes('the deals are opened in one seal', !r.why, r.why);
  for (const id of ids) op(owner, 'release', { id });
  let seals = 0, why = null;
  while (node.final.balance(shop.address).count < 1000 && seals < 20) { const q = tries(() => sealNext(node)); if (q.why) { why = q.why; break; } seals++; }
  yes('all of them are paid, a part in every seal', node.final.balance(shop.address).count === 1000, why ?? `${node.final.balance(shop.address).count} units after ${seals} seals`);
  yes('every one of those seals fits the old limit too (64 lines)', !why && node.seals.every((s) => s.seal.mint.outs.length <= 64), String(Math.max(...node.seals.map((s) => s.seal.mint.outs.length))));
}

console.log('300 recoveries due in the same seal');
{
  const node = net();
  const lost = Array.from({ length: 300 }, (_, i) => new Keypair(`lost${i}`, seed(1000 + i)).address), safe = Array.from({ length: 300 }, (_, i) => new Keypair(`safe${i}`, seed(5000 + i)).address);
  let prev = null, parent = node.net;
  // straight into the final state: what the chain would hold after 300 funded accounts asked for recovery
  let from = 1;
  const xs = lost.map((to, i) => { const x = createX(owner, { net: node.net, seq: i + 1, prev, to, moves: [{ parent, ranges: [[from, from + 99]] }] }, WORK); prev = x.z; from += 100; return x; });
  for (const x of xs) node.final.add(x);
  node.finalRecovers = new Map(lost.map((a, i) => [a, { r: { to: safe[i], z: String(i).padStart(96, '0') }, at: Date.now() - 1000, by: [] }]));
  let seals = 0, why = null;
  while (node.finalRecovers.size && seals < 20) { const q = tries(() => sealNext(node, [])); if (q.why) { why = q.why; break; } seals++; }
  yes('the chain goes on and everyone gets their XPC at the new address', !why && safe.every((a) => node.final.balance(a).count === 100), why ?? `${safe.filter((a) => node.final.balance(a).count === 100).length} of 300 after ${seals} seals`);
  yes('…in more than one seal', seals > 1, String(seals));
}

console.log('hash locks and payments that run out together (protocol 4)');
{
  const node = net(); node.netVersion = 4;
  const until = Date.now() - 500;
  for (let i = 0; i < 450; i++) { const id = String(i).padStart(96, '0'); node.finalEscrows.set(id, { id, type: 'htlc', payer: owner.address, to: shop.address, amount: 5, hash: 'a'.repeat(64), until, memo: '', status: 'open', opened: T0, closed: null }); }
  let seals = 0, why = null; const open = () => [...node.finalEscrows.values()].filter((e) => e.status === 'open').length;
  while (open() && seals < 20) { const q = tries(() => sealNext(node, [])); if (q.why) { why = q.why; break; } seals++; }
  yes('450 locks come back over a few seals', !why && open() === 0, why ?? `${open()} left`);

  const b = net(); b.netVersion = 4;
  const payers = Array.from({ length: 700 }, (_, i) => new Keypair(`payer${i}`, seed(9000 + i)).address);
  const id = 'c'.repeat(96);
  b.finalTokens.splits = new Map([[id, { id, creator: owner.address, to: shop.address, goal: 1_000_000, parts: null, until, memo: null, paid: payers.map((p, i) => [p, i + 1]), total: 700 * 701 / 2, status: 'open', opened: T0, closed: null }]]);
  seals = 0; why = null; const st = () => b.finalTokens.splits.get(id);
  while (st().status === 'open' && seals < 20) { const q = tries(() => sealNext(b, [])); if (q.why) { why = q.why; break; } seals++; }
  yes('a shared payment with 700 payers returns every unit exactly once', !why && st().status === 'expired' && payers.every((p, i) => b.final.balance(p).count === i + 1), why ?? `${st().status} after ${seals} seals`);
}

console.log('offers and small deals (protocol 5)');
{
  const offers = (node, until) => new Map([
    ...Array.from({ length: 250 }, (_, i) => { const id = String(i).padStart(96, '0'); return [id, { id, maker: shop.address, give: 'XPC', giveAmount: 3, want: 'f'.repeat(16), wantAmount: 1, to: null, until, status: 'open', opened: T0, closed: null, taker: null }]; }),
    ['e'.repeat(96), { id: 'e'.repeat(96), maker: shop.address, give: 'f'.repeat(16), giveAmount: 40, want: 'XPC', wantAmount: 1, to: null, until, status: 'open', opened: T0, closed: null, taker: null }],
    ['d'.repeat(96), { id: 'd'.repeat(96), maker: shop.address, give: 'XPC', giveAmount: 7, want: 'f'.repeat(16), wantAmount: 1, to: null, until: Date.now() + 86_400_000, status: 'open', opened: T0, closed: null, taker: null }],
  ]);
  const run = (v) => { const node = net(); node.netVersion = v; node.finalTokens.offers = offers(node, Date.now() - 500); node.finalTokens.balances = new Map([[`${'f'.repeat(16)}|${shop.address}`, 2]]); let why = null; for (let i = 0; i < 3 && !why; i++) why = tries(() => sealNext(node, [])).why ?? null; return { node, why, left: [...node.finalTokens.offers.values()].filter((x) => x.status === 'open').length }; };
  const old = run(4), now = run(5);
  yes('before protocol 5 an old offer stays until its maker cancels it', !old.why && old.left === 252, old.why ?? String(old.left));
  yes('from protocol 5 it gives everything back by itself, the live one stays', !now.why && now.left === 1 && now.node.final.balance(shop.address).count === 750 && now.node.finalTokens.balances.get(`${'f'.repeat(16)}|${shop.address}`) === 42, now.why ?? `${now.left} left, ${now.node.final.balance(shop.address).count} units`);
  const small = (v, amount) => { const node = net(); node.netVersion = v; return node.receive(makeEscrowOp(owner, { net: node.net, op: 'open', a: { to: shop.address, arbiter: null, amount, until: Date.now() + 86_400_000, memo: 'x', quiet: null }, time: Date.now() }, WORK + 4)); };
  yes('from protocol 5 a deal is at least 1 XPC', small(4, 1).status === 'ok' && /at least 1 XPC/.test(small(5, 999).error ?? '') && small(5, 1000).status === 'ok');
}

console.log('a popular validator');
{
  const node = net();
  const fans = Array.from({ length: 1500 }, (_, i) => ({ to: 'x' + String(i).padStart(48, '0') }));
  const L = node.final.clone(); let from = 1, prev = null;
  // 70 people with 10 XPC each behind one validator
  const kps = Array.from({ length: 70 }, (_, i) => new Keypair(`fan${i}`, seed(20_000 + i)));
  for (const [i, kp] of kps.entries()) { const x = createX(owner, { net: node.net, seq: i + 1, prev, to: kp.address, moves: [{ parent: node.net, ranges: [[from, from + 9999]] }] }, WORK); prev = x.z; from += 10_000; L.add(x); L.add(createX(kp, { net: node.net, seq: 1, prev: null, to: kp.address, lock: val.pub, moves: [{ parent: x.z, ranges: x.moves[0].ranges }] }, WORK)); }
  node.final = L;
  const r = tries(() => sealNext(node, []));
  yes('70 people behind one validator: its seal is valid and pays all of them', !r.why && r.v.mint.outs.length >= 70, r.why ?? `${r.v?.mint.outs.length} lines`);
  void fans;
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
