// xchain · open protocol, without a network: node test/open.test.mjs
//   no ranks; refundable deposits for tokens and relays; shared payments (list and open), cancel, expiry,
//   and that no XPC appears or vanishes
import { createHash } from 'node:crypto';
import { Keypair } from '../src/crypto.mjs';
import { Lattice } from '../src/lattice.mjs';
import { makeGenesis, createX } from '../src/x.mjs';
import { makeTokenOp, applyToken, copyTokens, emptyTokens, balanceOf, padIdOf, splitsOf, lockedInSplits, expireSplits } from '../src/tokens.mjs';
import { makeRankOp, applyRank, emptyRanks } from '../src/ranks.mjs';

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

const imp = kp('o-imp'), ann = kp('o-ann'), bob = kp('o-bob'), cat = kp('o-cat'), dan = kp('o-dan'), shop = kp('o-shop'), nonick = kp('o-nonick');
const EACH = 5_000_000; // 5,000 XPC each
const people = [ann, bob, cat, dan, shop, nonick];
const g = makeGenesis({ to: imp.address, ranges: [[1, EACH * people.length]], time: 0 });
let L = new Lattice(g, { work: WORK });
let prev = null;
people.forEach((k, i) => {
  const x = createX(imp, { net: L.net, seq: i + 1, prev, to: k.address, moves: [{ parent: g.z, ranges: [[i * EACH + 1, (i + 1) * EACH]] }] }, WORK);
  L.add(x); prev = x.z;
});
const NET = L.net;
const nickOf = new Map([[imp.address, 'x'], [ann.address, 'ann'], [bob.address, 'bob'], [cat.address, 'cat'], [dan.address, 'dan'], [shop.address, 'shop']]);
let st = emptyTokens();
let t = 50_000_000;
let V = 3;
const FEE = 10_000, TOKEN_DEP = 100_000, RELAY_DEP = 100_000;
const feeAddr = kp('o-fee').address;
const paid = new Map();
const xpcOf = (k) => L.balance(k.address ?? k).count + (paid.get(k.address ?? k) ?? 0);
const op = (who, o, a) => makeTokenOp(who, { net: NET, op: o, a, time: t }, WORK);
const ctx = (payouts, L2) => ({ L: L2, maturing: () => false, work: WORK, nickOf, fee: FEE, feeAddress: feeAddr, payouts, netVersion: V, deposits: { token: TOKEN_DEP, pad: 1_000_000, relay: RELAY_DEP } });
const settle = (payouts) => { for (const p of payouts) paid.set(p.to, (paid.get(p.to) ?? 0) + p.amount); };
const run = (who, o, a) => {
  const payouts = []; const L2 = L.clone(); const s2 = copyTokens(st);
  const r = applyToken(op(who, o, a), t, s2, ctx(payouts, L2));
  L = L2; st = s2; t += 1000; settle(payouts);
  return { ...r, payouts };
};
const no = (name, who, o, a, why) => throws(name, () => applyToken(op(who, o, a), t, copyTokens(st), ctx([], L.clone())), why);
const deposits = () => [...st.tokens.values()].reduce((n, x) => n + (x.deposit ?? 0), 0) + [...(st.relays ?? new Map()).values()].reduce((n, r) => n + r.deposit, 0);
const START = EACH * people.length;
const total = () => people.reduce((n, k) => n + xpcOf(k), 0) + (paid.get(feeAddr) ?? 0) + deposits() + lockedInSplits(st);

console.log('No ranks from version 3');
throws('a rank action is refused', () => applyRank(makeRankOp(ann, { net: NET, op: 'apply', a: { name: 'Ann', url: 'https://ann.example', about: '' }, time: t }, WORK), t, emptyRanks(), { imperator: imp.address, nickOf, work: WORK, netVersion: 3 }), 'ranks are gone');

console.log('Tokens: anyone with a nick, with a refundable deposit');
no('no nick, no token', nonick, 'create', { symbol: 'NN', name: 'x', decimals: 0, supply: 1, max: null, mintable: false }, 'with a nick');
no('the service field is gone', ann, 'create', { symbol: 'GOLD', name: 'Gold', decimals: 0, supply: 10, max: null, mintable: false, service: 'a'.repeat(16) }, 'no service field');
const annBefore = xpcOf(ann);
const gold = run(ann, 'create', { symbol: 'GOLD', name: 'Gold', decimals: 0, supply: 1000, max: null, mintable: false }).id;
yes('the deposit is locked and the fee paid', xpcOf(ann) === annBefore - TOKEN_DEP - FEE && st.tokens.get(gold).deposit === TOKEN_DEP);
no('symbols stay unique', bob, 'create', { symbol: 'GOLD', name: 'Gold 2', decimals: 0, supply: 1, max: null, mintable: false }, 'already taken');
run(ann, 'send', { id: gold, to: bob.address, amount: 10, memo: null });
no('retire only with the whole supply', ann, 'retire', { id: gold }, 'whole supply');
no('only the issuer retires', bob, 'retire', { id: gold }, 'only the issuer');
run(bob, 'send', { id: gold, to: ann.address, amount: 10, memo: null });
const ret = run(ann, 'retire', { id: gold });
yes('retire returns the deposit and removes the token', ret.payouts[0]?.amount === TOKEN_DEP && !st.tokens.has(gold) && balanceOf(st, gold, ann.address) === 0);
yes('no XPC appeared or vanished', total() === START, `${total()} vs ${START}`);
V = 2;
no('version 2: no retire yet', ann, 'retire', { id: gold }, 'protocol version 3');
V = 3;

console.log('Messenger relays: anyone with a nick, with a deposit');
no('no nick, no relay', nonick, 'relay', { url: 'https://r.example' }, 'with a nick');
no('https only', shop, 'relay', { url: 'http://r.example' }, 'https://');
const shopB = xpcOf(shop);
run(shop, 'relay', { url: 'https://relay.shop.example' });
yes('the relay is registered under the owner pad id, deposit locked', st.relays.get(padIdOf(shop.address))?.url === 'https://relay.shop.example' && xpcOf(shop) === shopB - RELAY_DEP);
run(shop, 'relay', { url: 'https://relay2.shop.example' });
yes('moving it costs no second deposit', st.relays.get(padIdOf(shop.address)).url === 'https://relay2.shop.example' && xpcOf(shop) === shopB - RELAY_DEP);
run(shop, 'relay', { url: '' });
yes('closing returns the deposit', !st.relays.has(padIdOf(shop.address)) && xpcOf(shop) === shopB);
no('nothing to close', shop, 'relay', { url: '' }, 'no relay to close');

console.log('Shared payment, fixed list: 1 and 2 pay, 3 does not → everyone refunded');
const DAY = 86_400_000;
const list = (amount = 100_000) => ({ to: shop.address, goal: 3 * amount, parts: [{ who: ann.address, amount }, { who: bob.address, amount }, { who: cat.address, amount }], until: t + DAY, memo: 'dinner' });
no('goal must equal the parts', ann, 'split', { ...list(), goal: 1 }, 'sum of the parts');
no('a payer twice', ann, 'split', { ...list(), parts: [{ who: bob.address, amount: 1 }, { who: bob.address, amount: 1 }], goal: 2 }, 'twice');
no('until too far', ann, 'split', { ...list(), until: t + 91 * DAY }, 'days ahead');
const s1 = run(ann, 'split', list()).id;
const a0 = xpcOf(ann), b0 = xpcOf(bob), c0 = xpcOf(cat), shop0 = xpcOf(shop);
no('not on the list', dan, 'chip', { id: s1, amount: 100_000 }, 'not among the payers');
no('exactly your part', ann, 'chip', { id: s1, amount: 99_999 }, 'exactly');
run(ann, 'chip', { id: s1, amount: 100_000 });
run(bob, 'chip', { id: s1, amount: 100_000 });
no('only once', ann, 'chip', { id: s1, amount: 100_000 }, 'already paid');
yes('the network holds what was paid', lockedInSplits(st) === 200_000 && xpcOf(ann) === a0 - 100_000 && xpcOf(bob) === b0 - 100_000);
yes('no XPC appeared or vanished (held)', total() === START);
// cat stays silent; the time runs out: the seal returns everything by itself
t += DAY;
no('no paying after the time', cat, 'chip', { id: s1, amount: 100_000 }, 'time for this payment is over');
{ const payouts = []; const s2 = copyTokens(st); expireSplits(s2, t, payouts); st = s2; settle(payouts);
  yes('expired: 1 and 2 got their money back, z got nothing', splitsOf(st).get(s1).status === 'expired' && xpcOf(ann) === a0 && xpcOf(bob) === b0 && xpcOf(cat) === c0 && xpcOf(shop) === shop0); }
yes('no XPC appeared or vanished (refunded)', total() === START);

console.log('Shared payment, fixed list: everyone pays → all goes to z at once');
const s2 = run(dan, 'split', { ...list(50_000), until: t + DAY }).id;
const shop1 = xpcOf(shop);
run(ann, 'chip', { id: s2, amount: 50_000 }); run(bob, 'chip', { id: s2, amount: 50_000 });
const last = run(cat, 'chip', { id: s2, amount: 50_000 });
yes('the last part completes it: 150 XPC to z', splitsOf(st).get(s2).status === 'done' && last.payouts.some((p) => p.to === shop.address && p.amount === 150_000) && xpcOf(shop) === shop1 + 150_000);
no('a done payment takes nothing more', ann, 'chip', { id: s2, amount: 1 }, 'already done');
yes('no XPC appeared or vanished', total() === START);

console.log('Shared payment, open to anyone (crowdfunding) and cancel');
const s3 = run(ann, 'split', { to: shop.address, goal: 300_000, parts: null, until: t + DAY, memo: null }).id;
run(dan, 'chip', { id: s3, amount: 120_000 });
run(dan, 'chip', { id: s3, amount: 30_000 });
run(nonick, 'chip', { id: s3, amount: 50_000 });
no('not above what is missing', bob, 'chip', { id: s3, amount: 100_001 }, 'still missing');
no('only the creator cancels', dan, 'unsplit', { id: s3 }, 'only the creator');
const d0 = xpcOf(dan), n0 = xpcOf(nonick);
const cancel = run(ann, 'unsplit', { id: s3 });
yes('cancel refunds every payer', splitsOf(st).get(s3).status === 'cancelled' && cancel.payouts.length === 2 && xpcOf(dan) === d0 + 150_000 && xpcOf(nonick) === n0 + 50_000);
yes('no XPC appeared or vanished', total() === START);

console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}✓ ${pass} passed, ${fail} failed\x1b[0m`);
process.exit(fail ? 1 : 0);
