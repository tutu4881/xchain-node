// SDK test against the running test network:  node sdk/test.mjs
import { Account, XChain, formatXPC, parseXPC, XChainError } from './xchain.mjs';
import { Challenges, verifyLogin, issueSession, readSession } from './server.mjs';
import { loadWallet, httpUrl } from '../src/common.mjs';

const C = { red: '\x1b[31m', green: '\x1b[32m', cyan: '\x1b[36m', reset: '\x1b[0m' };
let pass = 0, fail = 0;
const ok = (c, m) => { c ? pass++ : fail++; console.log(`   ${c ? C.green + '✓' : C.red + '✗'} ${m}${C.reset}`); };
const step = (s) => console.log(`\n${C.cyan}${s}${C.reset}`);
const code = async (fn) => { try { await fn(); return null; } catch (e) { return e instanceof XChainError ? e.code : 'NOT_SDK:' + e.message; } };

const chain = new XChain({ nodes: ['http://127.0.0.1:9999', httpUrl(1), httpUrl(2)] }); // first one is dead on purpose

step('1) amounts & network');
ok(parseXPC('2.5') === 2500 && parseXPC('0,001') === 1 && formatXPC(1234567) === '1,234.567 XPC', 'parse/format XPC');
ok(await code(() => parseXPC('abc')) === 'INVALID_AMOUNT' && await code(() => parseXPC('0')) === 'INVALID_AMOUNT', 'bad amounts → INVALID_AMOUNT');
const info = await chain.info();
ok(info.ticker === 'XPC' && info.nickFee === 1000 && /^x/.test(info.feeAddress), `info(): ${info.ticker}, nick ${formatXPC(info.nickFee)}, height ${info.height} (dead first node skipped)`);

step('2) account & backups');
const a = await Account.create();
ok(/^x[0-9a-f]{48}$/.test(a.address), `create() → ${a.address.slice(0, 14)}…`);
const w = a.words();
ok((await Account.fromWords(w.join(' '))).account.address === a.address, 'fromWords → same address');
const typo = [...w]; typo[3] = typo[3].slice(0, 4) + (typo[3][4] === 'k' ? 'm' : 'k');
const fx = await Account.fromWords(typo.join(' ')).catch((e) => e);
ok(fx.account?.address === a.address || fx.code === 'INVALID_WORDS', `one typo → ${fx.fixed ? 'fixed automatically' : fx.code}`);
ok(await code(() => Account.fromWords('hello world')) === 'INVALID_WORDS', 'garbage → INVALID_WORDS');
ok(a.checkWords({ 0: w[0], 13: w[13], 23: w[23] }) && !a.checkWords({ 0: w[1] }), 'checkWords()');
const p = a.parts();
ok((await Account.fromParts([p[2].words.join(' '), p[0].words.join(' ')])).address === a.address, 'fromParts (3 + 1) → same address');
ok(await code(() => Account.fromParts([p[1].words.join(' '), p[1].words.join(' ')])) === 'INVALID_PARTS', 'same part twice → INVALID_PARTS');
ok(await code(() => a.keyFile('short')) === 'WEAK_PASSWORD', 'weak key-file password → WEAK_PASSWORD');
const kf = await a.keyFile('correct horse battery');
ok(kf.filename.endsWith('.xkey') && (await Account.fromKeyFile(kf.text, 'correct horse battery')).address === a.address, `keyFile → ${kf.filename} → same address`);
ok(await code(() => Account.fromKeyFile(kf.text, 'nope nope nope')) === 'BAD_PASSWORD', 'wrong key-file password → BAD_PASSWORD');
const stored = await a.lock('device-pass');
ok(!JSON.stringify(stored).includes(w[0]) && (await Account.unlock(stored, 'device-pass')).address === a.address, 'lock/unlock on device (secret not readable)');

step('2b) hardware key (WebAuthn PRF secret)');
{
  const prf = crypto.getRandomValues(new Uint8Array(32));
  const box = await a.lockWithKey(prf);
  ok(box.kind === 'xchain-key-hw' && !JSON.stringify(box).includes(w[0]), 'lockWithKey: code sealed by the key secret (no words inside)');
  ok((await Account.unlockWithKey(box, prf)).address === a.address, 'unlockWithKey with the same secret → same account');
  ok(await code(() => Account.unlockWithKey(box, crypto.getRandomValues(new Uint8Array(32)))) === 'WRONG_KEY', 'another key → WRONG_KEY');
  ok(await code(() => Account.unlockWithKey({ ...box, address: 'x' + 'b'.repeat(48) }, prf)) === 'WRONG_KEY', 'tampered record → WRONG_KEY');
  ok(await code(() => a.lockWithKey(new Uint8Array(8))) === 'BAD_KEY_SECRET', 'too short secret → refused');
}

step('3) sign in with xchain (no email)');
const ch = new Challenges({ domain: 'example.com' });
const c1 = ch.create();
const proof = await a.signLogin(c1);
ok(ch.consume(proof.nonce) && verifyLogin(proof, { domain: 'example.com' }).address === a.address, 'challenge → proof → server knows only the address');
ok(!ch.consume(proof.nonce), 'same nonce again → refused (replay)');
ok(verifyLogin(proof, { domain: 'evil.example' }).error === 'WRONG_DOMAIN', 'proof made for example.com rejected by another site');
const b = await Account.create();
ok(verifyLogin({ ...proof, address: b.address }, { domain: 'example.com' }).error === 'KEY_ADDRESS_MISMATCH', 'claiming someone else\'s address → rejected');
ok(verifyLogin({ ...proof, pub: b.pub, address: b.address }, { domain: 'example.com' }).error === 'BAD_SIGNATURE', 'someone else\'s key without their signature → rejected');
ok(verifyLogin({ ...proof, issuedAt: Date.now() - 3_600_000 }, { domain: 'example.com' }).error === 'EXPIRED', 'old proof → EXPIRED');
const secret = 'x'.repeat(48);
const tok = issueSession(a.address, secret);
ok(readSession(tok, secret)?.address === a.address && readSession(tok.slice(0, -2) + 'AA', secret) === null && readSession(tok, 'y'.repeat(48)) === null, 'session token: valid / tampered / wrong secret');

step('4) chain actions');
const n0 = await chain.account(a.address);
ok(n0.balance === 0 && n0.nick === null, 'new account: 0 XPC, no nick');
ok(await code(() => chain.claimNick(a, 'abc_' + Date.now().toString(36))) === 'INSUFFICIENT_FUNDS', 'nick with 0 XPC → INSUFFICIENT_FUNDS');
const u1 = await Account.fromWords((await import('../src/words.mjs')).toWords(loadWallet('user1').entropy).join(' ')).then((r) => r.account);
const g = await chain.send(u1, a.address, '3');
ok(await chain.waitFinal(g.id) === 'final', 'user1 sends 3 XPC (SDK send + waitFinal)');
ok((await chain.account(a.address)).balance === 3000, 'balance 3 XPC');
const nick = 'sdk' + Date.now().toString(36).slice(-5);
ok((await chain.nickStatus(nick)).status === 'free' && (await chain.nickStatus('admin')).status === 'reserved' && (await chain.nickStatus('Bad Nick!')).status === 'invalid', 'nickStatus: free / reserved / invalid');
let prog = 0;
const cn = await chain.claimNick(a, nick, { onProgress: (n) => (prog = n) });
await chain.waitFinal(cn.id);
const acc = await chain.account(a.address);
ok(acc.nick === nick && acc.balance === 2000, `claimNick → @${nick}, balance ${formatXPC(acc.balance)}${prog ? `, progress events up to ${prog}` : ''}`);
ok(await code(() => chain.claimNick(b, nick)) === 'NICK_TAKEN', 'same nick for another account → NICK_TAKEN');
ok(await chain.resolve('@' + nick) === a.address && await code(() => chain.resolve('@nobody_' + Date.now())) === 'NICK_NOT_FOUND', 'resolve @nick');
const s2 = await chain.send(a, u1.address, '0.5');
await chain.waitFinal(s2.id);
ok(await code(() => chain.send(a, a.address, '1')) === 'SELF_SEND', 'send to self → SELF_SEND');
ok(await code(() => chain.send(a, u1.address, '100')) === 'INSUFFICIENT_FUNDS', 'send more than balance → INSUFFICIENT_FUNDS');
const h = await chain.history('@' + nick);
ok(h.length >= 3 && h.some((i) => i.kind === 'nick-claim') && h.some((i) => i.dir === 'in' && i.amount === 3000) && h.some((i) => i.dir === 'out' && i.amount === 500), `history(@nick): ${h.map((i) => `${i.kind}/${i.dir}/${formatXPC(i.amount)}`).join(', ')}`);

console.log(`\n${fail ? C.red : C.green}${pass} ✓ / ${fail} ✗${C.reset}`);
if (fail) process.exitCode = 1;
