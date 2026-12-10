// Checks web/xcrypto.mjs against Node (src/*). node web/selftest.mjs [--live]
// --live: also real X into a running test network (a transfer and a nick, built by the «browser» code).

import { createHash, randomBytes as rb } from 'node:crypto';
import * as W from '../sdk/xcrypto.mjs';
import { Keypair as NodeKP, verifySig, addressOf } from '../src/crypto.mjs';
import { toWords as nodeWords, fromWords as nodeFromWords } from '../src/words.mjs';
import { httpUrl, loadConfig, loadWallet } from '../src/common.mjs';
import { buildX as nodeBuildX } from '../src/lattice.mjs';
import { pickUnits } from '../src/nickops.mjs';

const C = { red: '\x1b[31m', green: '\x1b[32m', cyan: '\x1b[36m', dim: '\x1b[2m', reset: '\x1b[0m' };
let pass = 0, fail = 0;
const ok = (c, m) => { c ? pass++ : fail++; console.log(`   ${c ? C.green + '✓' : C.red + '✗'} ${m}${C.reset}`); };
const step = (s) => console.log(`\n${C.cyan}${s}${C.reset}`);
const ms = (t0) => `${Math.round(performance.now() - t0)} ms`;

step('1) hashes against node:crypto');
{
  let good = 0;
  for (let k = 0; k < 300; k++) {
    const m = rb(k * 3 % 400);
    good += W.toHex(W.sha384(m)) === createHash('sha384').update(m).digest('hex') ? 1 : 0;
    good += W.toHex(W.sha512(m)) === createHash('sha512').update(m).digest('hex') ? 1 : 0;
    good += W.toHex(W.shake256(m, 200)) === createHash('shake256', { outputLength: 200 }).update(m).digest('hex') ? 1 : 0;
    good += W.toHex(W.shake128(m, 300)) === createHash('shake128', { outputLength: 300 }).update(m).digest('hex') ? 1 : 0;
  }
  ok(good === 1200, `SHA-384, SHA-512, SHAKE256, SHAKE128 on 300 random messages (${good}/1200)`);
  ok(W.hash('héllo xchain ✓ 你好') === createHash('sha384').update('héllo xchain ✓ 你好').digest('hex'), 'UTF-8 text → the same hash');
}

step('2) word list and 24 words');
{
  let t0 = performance.now();
  W.wordlist();
  ok(true, `list built and fingerprint ${W.WORDLIST_FINGERPRINT} matched (${ms(t0)})`);
  let same = 0;
  for (let k = 0; k < 50; k++) {
    const e = rb(32);
    const a = W.toWords(e).join(' '), b = nodeWords(e).join(' ');
    same += a === b && Buffer.from(W.fromWords(b).bytes).equals(e) ? 1 : 0;
  }
  ok(same === 50, `50 secrets: words as in Node and back (${same}/50)`);
  const e = rb(32), ws = W.toWords(e);
  const typo = [...ws]; typo[6] = typo[6].slice(0, 2) + (typo[6][2] === 'k' ? 'm' : 'k') + typo[6].slice(3);
  let fixed = null; try { fixed = W.fromWords(typo.join(' ')); } catch { /* not fixed */ }
  ok(!fixed || Buffer.from(fixed.bytes).equals(e), `typo in word #7 ${fixed ? 'fixed by itself' : 'noticed'}`);
}

step('3) keys: browser = Node byte for byte');
{
  let same = 0, t = 0;
  for (let k = 0; k < 6; k++) {
    const e = rb(32);
    const t0 = performance.now();
    const w = await W.Keypair.fromEntropy(e);
    t += performance.now() - t0;
    const n = new NodeKP('n', e);
    same += w.pub === n.pub && w.address === n.address ? 1 : 0;
  }
  ok(same === 6, `6 random secrets → the same keys and addresses (${same}/6, ≈ ${Math.round(t / 6)} ms per key)`);
  const u1 = loadWallet('user1');
  const w1 = await W.Keypair.fromEntropy(new Uint8Array(u1.entropy));
  ok(w1.address === u1.address, `wallet user1 from the same secret → the same address ${w1.address.slice(0, 12)}…`);
}

step('4) the node\'s check accepts browser signatures');
{
  const w = await W.Keypair.fromEntropy(W.randomBytes(32));
  let good = 0, t = 0;
  for (let k = 0; k < 25; k++) {
    const z = W.hash('message ' + k);
    const t0 = performance.now();
    const u = await w.sign(z);
    t += performance.now() - t0;
    good += verifySig(w.pub, z, u) ? 1 : 0;
  }
  ok(good === 25, `25 signatures — all valid (${good}/25, ≈ ${Math.round(t / 25)} ms per signature)`);
  const z = W.hash('a'), u = await w.sign(z);
  const bad = u.slice(0, 300) + (u[300] === '0' ? '1' : '0') + u.slice(301);
  ok(!verifySig(w.pub, z, bad) && !verifySig(w.pub, W.hash('b'), u), 'a broken signature and someone else\'s message — rejected');
}

step('5) «2 of 3» parts and the key file');
{
  const e = W.randomBytes(32);
  const parts = W.splitSecret(e);
  const pairs = [[0, 1], [0, 2], [1, 2], [2, 0]];
  ok(pairs.every(([a, b]) => Buffer.from(W.combineParts([parts[a].words.join(' '), parts[b].words.join(' ')])).equals(Buffer.from(e))), 'any two parts restore the code');
  let one = false; try { W.combineParts([parts[0].words.join(' '), parts[0].words.join(' ')]); } catch { one = true; }
  ok(one, 'one part (even twice) — does not restore');
  let notFull = false; try { W.fromWords(parts[0].words.join(' ')); } catch { notFull = true; }
  ok(notFull, 'a part cannot be mistaken for the full code (another checksum)');
  const t0 = performance.now();
  const box = await W.lockSecret(e, 'a-very-long-password', 'x' + 'a'.repeat(48));
  const back = await W.unlockSecret(box, 'a-very-long-password');
  ok(Buffer.from(back).equals(Buffer.from(e)), `key file: encrypted and decrypted (${ms(t0)})`);
  let wrong = false; try { await W.unlockSecret(box, 'another password'); } catch { wrong = true; }
  ok(wrong, 'wrong password — refused');
  let swapped = false; try { await W.unlockSecret({ ...box, address: 'x' + 'b'.repeat(48) }, 'a-very-long-password'); } catch { swapped = true; }
  ok(swapped, 'swapped address in the file — refused (the address is protected by the encryption)');
}

if (process.argv.includes('--live')) {
  step('6) real X into the test network');
  const A = httpUrl(1);
  const api = async (p, b) => (await fetch(A + p, b ? { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(b) } : undefined)).json();
  const cfg = loadConfig();
  const rules = await api('/rules');
  const waitFinal = async (id) => { for (let k = 0; k < 60; k++) { if ((await api(`/x/${id}`)).state === 'final') return true; await new Promise((r) => setTimeout(r, 700)); } return false; };
  const w = await W.Keypair.fromEntropy(W.randomBytes(32));
  // user1 (Node) gives the new browser account 3 XPC
  const u1 = loadWallet('user1');
  const s1 = await api(`/account/${u1.address}`);
  const free1 = s1.unspent.filter((u) => u.final && !u.lock && !u.maturing);
  const gift = nodeBuildX(u1, { net: cfg.genesis.z, work: (await api('/work')).bits, head: s1.head, unspent: free1 }, w.address, pickUnits(free1, 3000), { hold: 0 });
  await api('/x', gift);
  ok(await waitFinal(gift.z), 'user1 → new account 3 XPC');
  // a transfer built by the browser code
  let acc = await api(`/account/${w.address}`);
  let free = W.freeOf(acc);
  const x = await W.buildX(w, { net: cfg.genesis.z, work: (await api('/work')).bits, head: acc.head, unspent: free }, u1.address, W.pickUnits(free, 500));
  const r = await api('/x', x);
  ok(r.status === 'ok' && await waitFinal(x.z), `a 0.5 XPC transfer built and signed by the «browser» — under a seal`);
  // nick
  const name = 'web' + Math.random().toString(36).slice(2, 8);
  acc = await api(`/account/${w.address}`);
  free = W.freeOf(acc);
  const t0 = performance.now();
  const nx = await W.buildX(w, { net: cfg.genesis.z, work: (await api('/work')).bits + W.nickExtra(name, cfg.nickWork), head: acc.head, unspent: free }, rules.feeAddress ?? cfg.genesis.to, W.pickUnits(free, rules.nickFee), { nick: { op: 'claim', name } });
  const nr = await api('/x', nx);
  ok(nr.status === 'ok' && await waitFinal(nx.z), `nick @${name} for 1 XPC (${ms(t0)} with work)`);
  const who = await api(`/nick/${name}`);
  ok(who.address === w.address, `@${name} → ${who.address?.slice(0, 12)}…`);
}

console.log(`\n${fail ? C.red : C.green}${pass} ✓ / ${fail} ✗${C.reset}`);
if (fail) process.exitCode = 1;
