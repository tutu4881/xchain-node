// xchain · test of tools for services (no network): node test/tools.test.mjs
//   payment reference (X version 2) · service tokens · fair randomness · payment requests (SDK)
import { Keypair, hash } from '../src/crypto.mjs';
import { Lattice } from '../src/lattice.mjs';
import { makeGenesis, checkX, createX } from '../src/x.mjs';
import { makeTokenOp, applyToken, copyTokens, emptyTokens, balanceOf } from '../src/tokens.mjs';
import { makeRandOp, applyRand, emptyRands, randResult } from '../src/rand.mjs';
import { Account, makeInvoice, parseInvoice, makeSecret, randResult as sdkRandResult } from '../sdk/xchain.mjs';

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

console.log('Payment reference (X version 2)');
{
  const a = kp('payer'), b = kp('shop');
  const base = { net: NET, seq: 1, prev: null, to: b.address, moves: [{ parent: 'f'.repeat(96), ranges: [[1, 5]] }] };
  const x1 = createX(a, base, WORK);
  yes('without a reference — version 1, as before', x1.v === 1 && !('memo' in x1) && checkX(x1, WORK) === a.address);
  const x2 = createX(a, { ...base, memo: 'order 1842' }, WORK);
  yes('with a reference — version 2, signature and work check out', x2.v === 2 && x2.memo === 'order 1842' && checkX(x2, WORK) === a.address);
  throws('reference changed after signing', () => checkX({ ...x2, memo: 'order 9999' }, WORK), 'z does not match');
  throws('empty reference', () => checkX(createX(a, { ...base, memo: '   ' }, WORK), WORK), 'payment reference');
  throws('reference with invisible characters', () => checkX(createX(a, { ...base, memo: 'a‮b' }, WORK), WORK), 'payment reference');
  throws('X version 1 with a memo field', () => checkX({ ...x1, memo: 'x' }, WORK), 'fields');
}

console.log('Service tokens');
{
  const issuer = kp('issuer'), bob = kp('bob2'), nonick = kp('nonick2');
  const g = makeGenesis({ to: issuer.address, ranges: [[1, 100_000]], time: 0 });
  let L = new Lattice(g, { work: WORK });
  let st = emptyTokens();
  const FEE = 10_000;
  const nickOf = new Map([[issuer.address, 'shop'], [bob.address, 'bob']]);
  let t = 50_000_000;
  const feeAddr = kp('net-fee').address;
  const op = (who, o, a) => makeTokenOp(who, { net: NET, op: o, a, time: t }, WORK);
  const ctx = (payouts, L2) => ({ L: L2, maturing: () => false, work: WORK, nickOf, fee: FEE, feeAddress: feeAddr, payouts });
  const run = (o) => { const payouts = []; const L2 = L.clone(); const st2 = copyTokens(st); const r = applyToken(o, t, st2, ctx(payouts, L2)); L = L2; st = st2; return { ...r, payouts }; };
  const no = (name, o, why) => throws(name, () => applyToken(o, t, copyTokens(st), ctx([], L.clone())), why);
  const create = (who, a = {}) => op(who, 'create', { symbol: 'GOLD', name: 'Gold points', decimals: 2, supply: 1000, max: 5000, mintable: true, ...a });
  no('no token without a nick', create(nonick), 'with a nick');
  no('symbol XPC is reserved', create(issuer, { symbol: 'XPC' }), 'reserved');
  const r = run(create(issuer));
  const id = r.id;
  yes('GOLD issued: 1000 with the issuer', balanceOf(st, id, issuer.address) === 1000 && st.tokens.get(id).symbol === 'GOLD');
  yes('fee 10 XPC: burned from the issuer, paid out to the network wallet', L.balance(issuer.address).count === 100_000 - FEE && r.payouts[0]?.to === feeAddr && r.payouts[0].amount === FEE);
  t += 1000;
  no('the same symbol a second time', create(bob), 'already taken');
  run(op(issuer, 'send', { id, to: bob.address, amount: 300, memo: 'bonus' }));
  yes('transfer 300 GOLD → bob', balanceOf(st, id, bob.address) === 300 && balanceOf(st, id, issuer.address) === 700);
  t += 1000;
  no('more than there is', op(bob, 'send', { id, to: issuer.address, amount: 301, memo: null }), 'not enough');
  no('minting — only the issuer', op(bob, 'mint', { id, to: bob.address, amount: 1 }), 'only the issuer');
  run(op(issuer, 'mint', { id, to: bob.address, amount: 3999 }));
  t += 1000;
  no('over the cap 5000', op(issuer, 'mint', { id, to: bob.address, amount: 2 }), 'over the cap');
  run(op(bob, 'burn', { id, amount: 99 }));
  yes('99 burned: 4900 in the network', st.tokens.get(id).supply === 4900 && balanceOf(st, id, bob.address) === 4200);
  t += 1000;
  run(op(issuer, 'freeze', { id }));
  no('no minting after freeze', op(issuer, 'mint', { id, to: bob.address, amount: 1 }), 'turned off');
  yes('sum of all balances = supply', [...st.balances.values()].reduce((x, y) => x + y, 0) === st.tokens.get(id).supply);
  no('stale action (over 10 min)', makeTokenOp(issuer, { net: NET, op: 'burn', a: { id, amount: 1 }, time: t - 11 * 60_000 }, WORK), 'stale');
}

console.log('Fair randomness');
{
  const svc = kp('casino'), other = kp('other2');
  const secret = 'ab'.repeat(32);
  const st = emptyRands();
  const keys = new Map([[10, 'k'.repeat(96)], [11, 'q'.repeat(96)]]);
  const ctx = (height) => ({ work: WORK, height, sealKeyAt: (h) => keys.get(h) ?? null });
  const t = 70_000_000;
  const op = (who, o, a) => makeRandOp(who, { net: NET, op: o, a, time: t }, WORK);
  const c = op(svc, 'commit', { c: hash(secret), note: 'draw #1' });
  applyRand(c, t, st, ctx(10));
  yes('fingerprint fixed in seal #10', st.get(c.z).at === 10 && !st.get(c.z).secret);
  throws('reveal in seal #11 — too early', () => applyRand(op(svc, 'reveal', { id: c.z, secret }), t, new Map(st), ctx(11)), 'too early');
  throws('someone else does not reveal', () => applyRand(op(other, 'reveal', { id: c.z, secret }), t, new Map(st), ctx(12)), 'only whoever');
  throws('wrong secret', () => applyRand(op(svc, 'reveal', { id: c.z, secret: 'cd'.repeat(32) }), t, new Map(st), ctx(12)), 'does not match');
  applyRand(op(svc, 'reveal', { id: c.z, secret }), t, st, ctx(12));
  yes('result = hash(secret + key of seal #11)', st.get(c.z).result === randResult(secret, keys.get(11)) && st.get(c.z).revealedAt === 12);
  yes('the SDK computes the same result', sdkRandResult(secret, keys.get(11)) === st.get(c.z).result);
  const s2 = makeSecret();
  yes('makeSecret: c = hash(secret)', s2.c === hash(s2.secret) && s2.secret.length === 64);
}

console.log('Payment requests (SDK)');
{
  const me = await Account.create();
  const { uri, invoice } = await makeInvoice({ to: me.address, units: 2500, memo: 'order 1842', label: 'Disk Cloud' }, me);
  yes('link xchain:pay?… with a signature', uri.startsWith('xchain:pay?') && invoice.signed === true);
  const back = await parseInvoice(uri);
  yes('read back: amount, address, reference, signature checked', back.units === 2500 && back.to === me.address && back.memo === 'order 1842' && back.signed === true);
  const forged = uri.replace('units=2500', 'units=25000');
  yes('amount changed — the signature no longer checks out', (await parseInvoice(forged)).signed === false);
  const plain = await makeInvoice({ to: me.address, units: 100, memo: 'tea' });
  yes('without a signature — signed: false', (await parseInvoice(plain.uri)).signed === false);
}

console.log(fail ? `\n✗ ${pass} passed, ${fail} failed` : `\n✓ ${pass} passed, 0 failed`);
process.exit(fail ? 1 : 0);
