// xchain · atomic swaps without a network: node test/swap.test.mjs
//   offer / take / cancel between XPC and service tokens, the protocol-version gate, and every way a take can fail
import { Keypair } from '../src/crypto.mjs';
import { Lattice } from '../src/lattice.mjs';
import { makeGenesis, createX } from '../src/x.mjs';
import { makeTokenOp, applyToken, copyTokens, emptyTokens, balanceOf, offersOf, lockedInOffers } from '../src/tokens.mjs';

const NET = 'a'.repeat(96);
const WORK = 4;
const kp = (n) => new Keypair(n, Buffer.alloc(32, n.charCodeAt(0) + n.length));
let pass = 0, fail = 0;
const yes = (name, cond, extra = '') => { if (cond) { pass++; console.log(`  ✓ ${name}`); } else { fail++; console.log(`  ✗ ${name}${extra ? ': ' + extra : ''}`); } };
const throws = (name, fn, why) => {
  try { fn(); fail++; console.log(`  ✗ ${name}: accepted, should not be`); }
  catch (e) {
    if (why && !e.message.includes(why)) { fail++; console.log(`  ✗ ${name}: «${e.message}» (expected «${why}»)`); }
    else { pass++; console.log(`  ✓ ${name} — ${e.message}`); }
  }
};

const shop = kp('swap-shop'), bob = kp('swap-bob'), carol = kp('swap-carol');
const g = makeGenesis({ to: shop.address, ranges: [[1, 100_000]], time: 0 });
let L = new Lattice(g, { work: WORK });
// bob gets 50,000 units of XPC
L.add(createX(shop, { net: L.net, seq: 1, prev: null, to: bob.address, moves: [{ parent: g.z, ranges: [[50_001, 100_000]] }] }, WORK));
let st = emptyTokens();
let t = 50_000_000;
const nickOf = new Map([[shop.address, 'shop'], [bob.address, 'bob']]);
const feeAddr = kp('swap-fee').address;
const op = (who, o, a) => makeTokenOp(who, { net: L.net, op: o, a, time: t }, WORK);
const ctx = (payouts, L2, netVersion = 2) => ({ L: L2, maturing: () => false, work: WORK, nickOf, fee: 10_000, feeAddress: feeAddr, payouts, netVersion });
const run = (o, v = 2) => { const payouts = []; const L2 = L.clone(); const st2 = copyTokens(st); const r = applyToken(o, t, st2, ctx(payouts, L2, v)); L = L2; st = st2; return { ...r, payouts }; };
const no = (name, o, why, v = 2) => throws(name, () => applyToken(o, t, copyTokens(st), ctx([], L.clone(), v)), why);
const xpcOf = (a) => L.balance(a).count;

console.log('Setup');
const gold = run(op(shop, 'create', { symbol: 'GOLD', name: 'Gold points', decimals: 0, supply: 1000, max: null, mintable: true })).id;
t += 1000;
yes('shop holds 1000 GOLD, bob 50,000 units of XPC', balanceOf(st, gold, shop.address) === 1000 && xpcOf(bob.address) === 50_000);
yes('no offers in the state before the first one', !('offers' in st));

console.log('Version gate');
const offer1 = op(shop, 'offer', { give: gold, giveAmount: 100, want: 'XPC', wantAmount: 5000, to: null, until: t + 86_400_000 });
no('protocol version 1 refuses swaps', offer1, 'protocol version 2', 1);

console.log('Token for XPC');
const o1 = run(offer1);
t += 1000;
yes('offer locks 100 GOLD of the maker', balanceOf(st, gold, shop.address) === 900 && offersOf(st).get(o1.id).status === 'open');
no('the maker cannot take their own offer', op(shop, 'take', { id: o1.id }), 'own offer');
no('carol has no XPC', op(carol, 'take', { id: o1.id }), 'not enough free XPC');
const shopXpc = xpcOf(shop.address);
const r1 = run(op(bob, 'take', { id: o1.id }));
t += 1000;
yes('bob gets the 100 GOLD', balanceOf(st, gold, bob.address) === 100);
yes('bob pays 5000 units: burned from bob, paid out to the shop', xpcOf(bob.address) === 45_000 && r1.payouts.length === 1 && r1.payouts[0].to === shop.address && r1.payouts[0].amount === 5000 && r1.payouts[0].kind === 'swap');
yes('the shop XPC on the ledger is untouched (the payout is minted by the seal)', xpcOf(shop.address) === shopXpc);
yes('the offer is filled by bob', offersOf(st).get(o1.id).status === 'filled' && offersOf(st).get(o1.id).taker === bob.address);
no('a filled offer cannot be taken again', op(carol, 'take', { id: o1.id }), 'already filled');

console.log('XPC for token');
const o2 = run(op(bob, 'offer', { give: 'XPC', giveAmount: 2000, want: gold, wantAmount: 40, to: shop.address, until: t + 3_600_000 }));
t += 1000;
yes('bob locks 2000 units of XPC (burned until the swap)', xpcOf(bob.address) === 43_000 && lockedInOffers(st) === 2000);
no('a private offer is not for carol', op(carol, 'take', { id: o2.id }), 'another address');
const r2 = run(op(shop, 'take', { id: o2.id }));
t += 1000;
yes('the shop gives 40 GOLD to bob', balanceOf(st, gold, shop.address) === 860 && balanceOf(st, gold, bob.address) === 140);
yes('the locked 2000 units are paid out to the shop', r2.payouts.length === 1 && r2.payouts[0].to === shop.address && r2.payouts[0].amount === 2000 && lockedInOffers(st) === 0);

console.log('Cancel and expiry');
const o3 = run(op(shop, 'offer', { give: gold, giveAmount: 60, want: 'XPC', wantAmount: 1, to: null, until: t + 10_000 }));
t += 1000;
no('only the maker cancels', op(bob, 'cancel', { id: o3.id }), 'only the maker');
t += 20_000;
no('an expired offer cannot be taken', op(bob, 'take', { id: o3.id }), 'expired');
run(op(shop, 'cancel', { id: o3.id }));
t += 1000;
yes('cancel returns the 60 GOLD', balanceOf(st, gold, shop.address) === 860 && offersOf(st).get(o3.id).status === 'cancelled');
no('a cancelled offer cannot be taken', op(bob, 'take', { id: o3.id }), 'already cancelled');

console.log('Bad offers');
no('same asset on both sides', op(shop, 'offer', { give: gold, giveAmount: 1, want: gold, wantAmount: 1, to: null, until: t + 1000 }), 'different');
no('unknown token', op(shop, 'offer', { give: 'f'.repeat(16), giveAmount: 1, want: 'XPC', wantAmount: 1, to: null, until: t + 1000 }), 'no such token');
no('more than the maker has', op(shop, 'offer', { give: gold, giveAmount: 861, want: 'XPC', wantAmount: 1, to: null, until: t + 1000 }), 'not enough');
no('longer than 90 days', op(shop, 'offer', { give: gold, giveAmount: 1, want: 'XPC', wantAmount: 1, to: null, until: t + 91 * 86_400_000 }), '90 days');
no('zero amount', op(shop, 'offer', { give: gold, giveAmount: 0, want: 'XPC', wantAmount: 1, to: null, until: t + 1000 }), 'from 1');
no('no such offer', op(bob, 'take', { id: 'e'.repeat(96) }), 'no such offer');

console.log(`\n${fail ? '✗' : '✓'} ${pass} passed, ${fail} failed`);
process.exitCode = fail ? 1 : 0;
