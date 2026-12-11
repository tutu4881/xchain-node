// xchain · the "Sign in with xchain" example site end to end: node test/login-example.test.mjs
//   start → a throwaway account signs → the callback checks it → only the browser that asked gets the session.
import { spawn } from 'node:child_process';
import { Account } from '../sdk/xchain.mjs';

const PORT = 47311, O = `http://localhost:${PORT}`;
let pass = 0, fail = 0;
const yes = (name, cond, extra = '') => { if (cond) { pass++; console.log(`  ✓ ${name}`); } else { fail++; console.log(`  ✗ ${name}${extra ? ': ' + extra : ''}`); } };
const srv = spawn(process.execPath, ['sdk/login-example/server.mjs'], { env: { ...process.env, PORT: String(PORT), XCHAIN_NODE: 'http://127.0.0.1:9' }, stdio: ['ignore', 'pipe', 'inherit'] });
await new Promise((ok) => srv.stdout.once('data', ok));
const cookie = (r, name) => (r.headers.getSetCookie?.() ?? []).map((c) => c.split(';')[0]).find((c) => c.startsWith(name + '='));
try {
  const page = await fetch(O + '/');
  yes('the page is served without a strict opener policy', page.ok && page.headers.get('cross-origin-opener-policy') === 'same-origin-allow-popups');
  yes('login.mjs is served', (await fetch(O + '/login.mjs')).ok);

  const s = await fetch(O + '/xchain/start', { method: 'POST' });
  const { request, code } = await s.json();
  const xl = cookie(s, 'xl');
  yes('a request for this domain, with a code and a key cookie', request.domain === `localhost:${PORT}` && code.startsWith('xl1.') && !!xl);

  const acc = await Account.create();
  const other = await Account.create();
  const forged = { ...(await other.signLogin(request)), address: acc.address };
  const bad = await (await fetch(O + '/xchain/callback', { method: 'POST', body: JSON.stringify({ proof: forged }) })).json();
  yes('a proof with someone else\'s key is refused', bad.ok === false, JSON.stringify(bad));

  const proof = await acc.signLogin(request);
  const cb = await (await fetch(O + '/xchain/callback', { method: 'POST', headers: { 'content-type': 'text/plain' }, body: JSON.stringify({ proof }) })).json();
  yes('the signed proof is accepted (plain-text body too)', cb.ok === true && cb.address === acc.address, JSON.stringify(cb));
  const again = await (await fetch(O + '/xchain/callback', { method: 'POST', body: JSON.stringify({ proof }) })).json();
  yes('the same proof a second time is refused', again.ok === false);

  const stranger = await (await fetch(`${O}/xchain/status/${request.nonce}`, { headers: { cookie: 'xl=nope' } })).json();
  yes('a browser without the key gets nothing', stranger.state === 'expired');
  const st = await fetch(`${O}/xchain/status/${request.nonce}`, { headers: { cookie: xl } });
  const sj = await st.json(), sid = cookie(st, 'sid');
  yes('the browser that asked is signed in', sj.state === 'signed' && sj.address === acc.address && !!sid);
  const twice = await (await fetch(`${O}/xchain/status/${request.nonce}`, { headers: { cookie: xl } })).json();
  yes('the result is handed out once', twice.state === 'expired');
  const me = await (await fetch(O + '/me', { headers: { cookie: sid } })).json();
  yes('the session knows the address', me?.address === acc.address);
  await fetch(O + '/logout', { method: 'POST', headers: { cookie: sid } });
  yes('sign out ends it', (await (await fetch(O + '/me', { headers: { cookie: sid } })).json()) === null);
} finally { srv.kill(); }
console.log(`\n${fail ? '✗' : '✓'} ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
