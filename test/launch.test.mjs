// xchain · launchpad (bonding curve → pool) without a network: node test/launch.test.mjs
//   launch rules, fees, slippage limits, graduation, pool swaps, and that no XPC or token unit appears or vanishes
import { createHash } from 'node:crypto';
import { Keypair } from '../src/crypto.mjs';
import { Lattice } from '../src/lattice.mjs';
import { makeGenesis, createX } from '../src/x.mjs';
import { makeTokenOp, applyToken, copyTokens, emptyTokens, balanceOf, curvesOf, lockedInLaunch, padIdOf } from '../src/tokens.mjs';
import { SUPPLY, CURVE_TOKENS, POOL_TOKENS, MAX_FEE_BPS } from '../src/launch.mjs';

const WORK = 4;
const kp = (n) => new Keypair(n, createHash('sha256').update(n).digest());
let pass = 0, fail = 0;
const yes = (name, cond, extra = '') => { if (cond) { pass++; console.log(`  ✓ ${name}`); } else { fail++; console.log(`  ✗ ${name}${extra ? ': ' + extra : ''}`); } };
const throws = (name, fn, why) => {
  try { fn(); fail++; console.log(`  ✗ ${name}: accepted, should not be`); }
  catch (e) {
    if (why && !e.message.includes(why)) { fail++; console.log(`  ✗ ${name}: «${e.message}» (expected «${why}»)`); }
    else { pass++; console.log(`  ✓ ${name} — ${e.message}`); }
  }
};

const imp = kp('lp-imp'), hub = kp('lp-hub'), shop = kp('lp-shop'), ann = kp('lp-ann'), bob = kp('lp-bob'), cat = kp('lp-cat'), nonick = kp('lp-nonick');
const EACH = 20_000_000; // 20,000 XPC each
const people = [hub, shop, ann, bob, cat, nonick];
const g = makeGenesis({ to: imp.address, ranges: [[1, EACH * people.length]], time: 0 });
let L = new Lattice(g, { work: WORK });
let prev = null;
people.forEach((k, i) => {
  const x = createX(imp, { net: L.net, seq: i + 1, prev, to: k.address, moves: [{ parent: g.z, ranges: [[i * EACH + 1, (i + 1) * EACH]] }] }, WORK);
  L.add(x); prev = x.z;
});
const NET = L.net;
const nickOf = new Map([[imp.address, 'x'], [hub.address, 'hub'], [shop.address, 'shop'], [ann.address, 'ann'], [bob.address, 'bob'], [cat.address, 'cat']]);
let st = emptyTokens();
let t = 90_000_000;
let V = 3;
const FEE = 10_000;
const feeK = kp('lp-fee'), feeAddr = feeK.address;
const paid = new Map(); // address → XPC units paid out by seals (the test does not mint them)
const xpcOf = (k) => L.balance(k.address ?? k).count + (paid.get(k.address ?? k) ?? 0);

const PAD_DEP = 1_000_000; // 1,000 XPC refundable deposit for a launchpad
const op = (who, o, a) => makeTokenOp(who, { net: NET, op: o, a, time: t }, WORK);
const ctx = (payouts, L2) => ({ L: L2, maturing: () => false, work: WORK, nickOf, fee: FEE, feeAddress: feeAddr, payouts, netVersion: V, deposits: { token: 100_000, pad: PAD_DEP, relay: 100_000 } });
const run = (who, o, a) => {
  const payouts = []; const L2 = L.clone(); const s2 = copyTokens(st);
  const r = applyToken(op(who, o, a), t, s2, ctx(payouts, L2));
  L = L2; st = s2; t += 1000;
  for (const p of payouts) paid.set(p.to, (paid.get(p.to) ?? 0) + p.amount);
  return { ...r, payouts };
};
const no = (name, who, o, a, why) => throws(name, () => applyToken(op(who, o, a), t, copyTokens(st), ctx([], L.clone())), why);
const total = () => people.reduce((n, k) => n + xpcOf(k), 0) + (paid.get(feeAddr) ?? 0) + lockedInLaunch(st) + [...(st.lpcfg ?? new Map()).values()].reduce((n, p) => n + (p.deposit ?? 0), 0);
const START = EACH * people.length;
const tokensAll = (id) => [...st.balances].filter(([k]) => k.startsWith(id + '|')).reduce((n, [, v]) => n + v, 0);
const cv = (id) => curvesOf(st).get(id);
const units = (id) => { const c = cv(id); return tokensAll(id) + (c.status === 'curve' ? c.left + Number(POOL_TOKENS) : c.pool.t); };

console.log('Setup: hub opens a launchpad (deposit), shop has none');
const HUB = padIdOf(hub.address), SHOP = padIdOf(shop.address);
no('a launchpad id is derived from its owner', hub, 'lpcfg', { service: SHOP, feeBps: 100, authorBps: 3000 }, 'your launchpad id');
no('no nick, no launchpad', nonick, 'lpcfg', { service: padIdOf(nonick.address), feeBps: 100, authorBps: 3000 }, 'with a nick');
const hub0 = xpcOf(hub);
run(hub, 'lpcfg', { service: HUB, feeBps: 100, authorBps: 3000 });
yes('opening a launchpad locks the deposit', xpcOf(hub) === hub0 - PAD_DEP && st.lpcfg.get(HUB).deposit === PAD_DEP);
const meme = (symbol, buy = 0, service = HUB) => ({ service, symbol, name: `${symbol} coin`, about: 'just for fun', image: '', buy });

console.log('Who may launch');
V = 2;
no('version 2: no launchpad', ann, 'launch', meme('DOGE'), 'protocol version 3');
V = 3;
no('no launches on a launchpad nobody opened', ann, 'launch', meme('DOGE', 0, SHOP), 'no such launchpad');
no('no nick, no launch', nonick, 'launch', meme('DOGE'), 'with a nick');
no('a bad image link', ann, 'launch', { ...meme('DOGE'), image: 'javascript:alert(1)' }, 'https://');
no('the first buy cannot take the whole curve', ann, 'launch', meme('DOGE', 9_000_000), 'whole curve');

console.log('Launch with a first buy');
const annBefore = xpcOf(ann);
const doge = run(ann, 'launch', meme('DOGE', 100_000)).id; // 100 XPC first buy
yes('the whole supply exists, nobody got it free', st.tokens.get(doge).supply === Number(SUPPLY) && !st.tokens.get(doge).mintable && units(doge) === Number(SUPPLY));
yes('ann holds only what she bought', balanceOf(st, doge, ann.address) === Number(CURVE_TOKENS) - cv(doge).left && balanceOf(st, doge, ann.address) > 0);
yes('ann paid 10 XPC fee + ≤ 100 XPC', annBefore - xpcOf(ann) <= 110_000 + 30 && annBefore - xpcOf(ann) > 100_000, `${annBefore - xpcOf(ann)}`);
no('the same symbol twice on Hub', bob, 'launch', meme('DOGE'), 'already taken');
yes('no XPC appeared or vanished', total() === START, `${total()} vs ${START}`);
no('a launched token cannot be minted', ann, 'mint', { id: doge, to: ann.address, amount: 1 }, 'turned off');

console.log('Fees of the service');
no('only the owner sets fees', ann, 'lpcfg', { service: HUB, feeBps: 0, authorBps: 0 }, 'your launchpad id');
no(`fee above ${MAX_FEE_BPS / 100}%`, hub, 'lpcfg', { service: HUB, feeBps: MAX_FEE_BPS + 1, authorBps: 0 }, 'feeBps 0');
run(hub, 'lpcfg', { service: HUB, feeBps: 200, authorBps: 5000 });
const hubBefore = xpcOf(hub), annMid = xpcOf(ann);
const b1 = run(bob, 'buy', { id: doge, xpc: 1_000_000, minOut: 0 });
const fee = b1.payouts.filter((p) => p.kind.startsWith('launch-')).reduce((n, p) => n + p.amount, 0);
yes('2% fee: half to the head, half to the author', fee > 19_000 && fee < 20_200 && xpcOf(hub) - hubBefore === fee - (xpcOf(ann) - annMid) && Math.abs((xpcOf(ann) - annMid) - fee / 2) <= 1, `fee ${fee}`);
yes('no XPC appeared or vanished', total() === START);

console.log('Slippage and bad trades');
no('minOut above what the curve gives: nothing moves', cat, 'buy', { id: doge, xpc: 1000, minOut: 1e15 }, 'price moved');
no('cat has no DOGE to sell', cat, 'sell', { id: doge, amount: 1000, minOut: 0 }, 'not enough tokens');
no('a pool swap before graduation', bob, 'swap', { id: doge, give: 'XPC', amount: 1000, minOut: 0 }, 'pool opens');
no('not a launchpad token', bob, 'buy', { id: 'f'.repeat(16), xpc: 1000, minOut: 0 }, 'not on the launchpad');
no('an account without XPC cannot buy', feeK, 'buy', { id: doge, xpc: 1000, minOut: 0 }, 'not enough free XPC');

console.log('Sell back');
const bobDoge = balanceOf(st, doge, bob.address), bobX = xpcOf(bob);
run(bob, 'sell', { id: doge, amount: Math.floor(bobDoge / 2), minOut: 1 });
yes('bob sold half and got XPC back', balanceOf(st, doge, bob.address) === bobDoge - Math.floor(bobDoge / 2) && xpcOf(bob) > bobX);
yes('tokens add up to the supply', units(doge) === Number(SUPPLY));
yes('no XPC appeared or vanished', total() === START);
// round trip: buy then sell everything must not make money
const catX = xpcOf(cat);
run(cat, 'buy', { id: doge, xpc: 500_000, minOut: 0 });
run(cat, 'sell', { id: doge, amount: balanceOf(st, doge, cat.address), minOut: 0 });
yes('a buy-and-sell round trip never makes money', xpcOf(cat) < catX, `${catX} → ${xpcOf(cat)}`);

console.log('Graduation into the pool');
let n = 0;
while (cv(doge).status === 'curve' && n++ < 200) run(cat, 'buy', { id: doge, xpc: 200_000, minOut: 0 });
const c = cv(doge);
yes('the curve sold out and the pool opened', c.status === 'pool' && c.pool.t === Number(POOL_TOKENS) && c.pool.x > 4_900_000 && c.pool.x < 5_100_000, `pool ${JSON.stringify(c.pool)}`);
yes('tokens add up to the supply', units(doge) === Number(SUPPLY));
yes('no XPC appeared or vanished', total() === START);
no('no more buying on the curve', bob, 'buy', { id: doge, xpc: 1000, minOut: 0 }, 'moved to its pool');
no('no more selling on the curve', bob, 'sell', { id: doge, amount: 10, minOut: 0 }, 'moved to its pool');
const p0 = { ...c.pool };
const s1 = run(bob, 'swap', { id: doge, give: 'XPC', amount: 100_000, minOut: 1 });
yes('swap XPC → DOGE in the pool', balanceOf(st, doge, bob.address) > 0 && cv(doge).pool.x > p0.x && cv(doge).pool.t < p0.t && s1.op === 'swap');
const k0 = BigInt(p0.x) * BigInt(p0.t), k1 = BigInt(cv(doge).pool.x) * BigInt(cv(doge).pool.t);
yes('x·y never goes down (the pool fee stays inside)', k1 >= k0);
const bobX2 = xpcOf(bob);
run(bob, 'swap', { id: doge, give: 'token', amount: balanceOf(st, doge, bob.address), minOut: 1 });
yes('swap DOGE → XPC in the pool', xpcOf(bob) > bobX2 && balanceOf(st, doge, bob.address) === 0);
no('a pool swap with too high minOut', bob, 'swap', { id: doge, give: 'XPC', amount: 1000, minOut: 1e15 }, 'price moved');
yes('tokens add up to the supply', units(doge) === Number(SUPPLY));
yes('no XPC appeared or vanished', total() === START);

console.log('A closed launchpad takes no fee, trading goes on, the deposit comes back');
const pepe = run(bob, 'launch', meme('PEPE')).id;
no('only the owner closes a launchpad', ann, 'lpclose', { service: HUB }, 'only the owner');
const hubB = xpcOf(hub);
const cl = run(hub, 'lpclose', { service: HUB });
yes('the deposit comes back', cl.payouts.length === 1 && xpcOf(hub) === hubB + PAD_DEP);
no('no new launches on a closed launchpad', ann, 'launch', meme('WIF'), 'no such launchpad');
const b2 = run(ann, 'buy', { id: pepe, xpc: 100_000, minOut: 0 });
yes('buy works, no fee paid out', b2.payouts.length === 0 && balanceOf(st, pepe, ann.address) > 0);
yes('no XPC appeared or vanished', total() === START);

console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}✓ ${pass} passed, ${fail} failed\x1b[0m`);
process.exit(fail ? 1 : 0);
