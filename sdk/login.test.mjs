// Sign in with xchain without a network: node sdk/login.test.mjs
//   requests and their checks, codes and links, proofs and forgeries, the store (callback flow), requirements
import * as C from './xcrypto.mjs';
import { Account } from './xchain.mjs';
import { createRequest, requestProblem, requestCode, requestLink, parseRequest, verifyProof, checkNeeds, LoginStore, originOf, describeNeeds } from './login.mjs';

let pass = 0, fail = 0;
const yes = (name, cond, extra = '') => { if (cond) { pass++; console.log(`  ✓ ${name}`); } else { fail++; console.log(`  ✗ ${name}${extra ? ': ' + extra : ''}`); } };
const throws = (name, fn, why) => { try { fn(); fail++; console.log(`  ✗ ${name}: accepted`); } catch (e) { const ok = !why || String(e.message).includes(why); ok ? pass++ : fail++; console.log(`  ${ok ? '✓' : '✗'} ${name} — ${e.message}`); } };

const words = (seed) => C.toWords(C.sha512(C.utf8(seed)).subarray(0, 32)).join(' ');
const ann = (await Account.fromWords(words('login-ann'))).account;
const eve = (await Account.fromWords(words('login-eve'))).account;

console.log('Requests');
const req = createRequest({ domain: 'shop.example', callback: 'https://shop.example/xchain/callback', statement: 'Sign in to Shop', need: { nick: true, minXpc: 10 } });
yes('a request is valid', requestProblem(req) === null);
yes('the code round-trips', JSON.stringify(parseRequest(requestCode(req))) === JSON.stringify(req));
yes('the link round-trips', JSON.stringify(parseRequest(requestLink(req))) === JSON.stringify(req));
yes('a link inside a command line is found', parseRequest(`xchain login ${requestCode(req)}`)?.nonce === req.nonce);
yes('origin is https for a public host', originOf(req) === 'https://shop.example');
yes('origin is http for localhost', originOf({ domain: 'localhost:3000' }) === 'http://localhost:3000');
yes('needs read as text', describeNeeds(req.need).join(', ') === 'a @nick, at least 10 XPC');
throws('a reply address on another host', () => createRequest({ domain: 'shop.example', callback: 'https://evil.example/cb' }), 'not on shop.example');
throws('a plain-http reply address', () => createRequest({ domain: 'shop.example', callback: 'http://shop.example/cb' }), 'not https');
yes('plain http is fine on localhost', createRequest({ domain: 'localhost:8080', callback: 'http://localhost:8080/cb' }).callback === 'http://localhost:8080/cb');
throws('a domain with a path', () => createRequest({ domain: 'shop.example/x' }), 'plain host');
throws('a statement with invisible characters', () => createRequest({ domain: 'shop.example', statement: 'Sign in‮' }), 'invisible');
throws('an unknown requirement', () => createRequest({ domain: 'shop.example', need: { kyc: true } }), 'unknown requirement');
yes('an expired request is refused', /expired/.test(requestProblem({ ...req, issuedAt: req.issuedAt - 600_000, expiresAt: req.issuedAt - 1 })));
yes('a 1-hour window is refused', /time window/.test(requestProblem({ ...req, expiresAt: req.issuedAt + 3600_000 })));
yes('garbage is not a request', parseRequest('hello') === null && requestProblem(null) !== null);

console.log('Proofs');
const proof = await ann.signLogin(req);
yes('a proof checks', (await verifyProof(proof, { domain: 'shop.example', request: req })).address === ann.address);
yes('the same proof on another site', (await verifyProof(proof, { domain: 'other.example', request: req })).error === 'WRONG_DOMAIN');
const req2 = createRequest({ domain: 'shop.example' });
yes('the proof for another request', (await verifyProof(proof, { domain: 'shop.example', request: req2 })).error === 'WRONG_REQUEST');
yes('a changed address', (await verifyProof({ ...proof, address: eve.address }, { domain: 'shop.example', request: req })).error === 'KEY_ADDRESS_MISMATCH');
yes('someone else\'s key with their address', (await verifyProof({ ...proof, address: eve.address, pub: eve.pub }, { domain: 'shop.example', request: req })).error === 'BAD_SIGNATURE');
const flip = proof.u.slice(0, 200) + (proof.u[200] === '0' ? '1' : '0') + proof.u.slice(201);
yes('a broken Ed25519 half', (await verifyProof({ ...proof, u: flip }, { domain: 'shop.example', request: req })).error === 'BAD_SIGNATURE');
const flip2 = proof.u.slice(0, 4000) + (proof.u[4000] === '0' ? '1' : '0') + proof.u.slice(4001);
yes('a broken ML-DSA half', (await verifyProof({ ...proof, u: flip2 }, { domain: 'shop.example', request: req })).error === 'BAD_SIGNATURE');
yes('after the request expired', (await verifyProof(proof, { domain: 'shop.example', request: req, now: req.expiresAt + 1 })).error === 'EXPIRED');

console.log('Store (the callback flow)');
const store = new LoginStore({ domain: 'shop.example', callback: 'https://shop.example/cb' });
const { request, key } = store.create();
yes('open before signing', store.take(request.nonce, key).state === 'open');
const p = await ann.signLogin(request);
yes('a foreign proof is refused', (await store.submit(proof)).error === 'UNKNOWN_OR_EXPIRED');
yes('the proof is accepted', (await store.submit(p)).address === ann.address);
yes('a second proof for the same request', (await store.submit(await eve.signLogin(request))).error === 'ALREADY_SIGNED');
yes('a wrong key learns nothing', store.take(request.nonce, 'f'.repeat(48)).state === 'expired');
const t = store.take(request.nonce, key);
yes('the browser that asked gets the address', t.state === 'signed' && t.address === ann.address);
yes('only once', store.take(request.nonce, key).state === 'expired');

console.log('Requirements');
const units = (n) => [[1, n]];
const fake = (acct) => async () => acct;
let r = await checkNeeds(ann.address, { nick: true, minXpc: 10, minStake: 5 }, { node: fake({ nick: 'ann', count: 20_000, unspent: [{ ranges: units(6000), lock: 'h' }, { ranges: units(14_000) }] }) });
yes('nick, balance and stake are met', r.ok && r.nick === 'ann' && r.xpc === 20 && r.staked === 6);
r = await checkNeeds(ann.address, { nick: true, minXpc: 100, minStake: 10 }, { node: fake({ nick: null, count: 20_000, unspent: [{ ranges: units(20_000) }] }) });
yes('each missing requirement is named', !r.ok && r.missing.join(',') === 'nick,minXpc,minStake');

console.log('a full store of old requests (audit 2026-12)');
{
  const st = new LoginStore({ domain: 'shop.example', callback: 'https://shop.example/cb', max: 50, ttlMs: 1 });
  for (let i = 0; i < 50; i++) st.create();
  await new Promise((r) => setTimeout(r, 20));
  let ok = true; try { st.create(); } catch (e) { ok = e.message; }
  yes('expired requests make room for new ones', ok === true && st.open.size === 1, String(ok));
  const st2 = new LoginStore({ domain: 'shop.example', callback: 'https://shop.example/cb', max: 50 });
  for (let i = 0; i < 50; i++) st2.create();
  let why = ''; try { st2.create(); } catch (e) { why = e.message; }
  yes('a store full of live requests says so', why === 'too many open sign-in requests', why);
}

console.log(`\n${fail ? '✗' : '✓'} ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
