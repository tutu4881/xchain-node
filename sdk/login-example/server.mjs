// A complete site with "Sign in with xchain", in one file and one page, with no dependencies.
//   node sdk/login-example/server.mjs              → http://localhost:8088
//   SITE_DOMAIN=shop.example SITE_ORIGIN=https://shop.example PORT=8088 node sdk/login-example/server.mjs
// Behind https in production set SITE_DOMAIN (the host in the address bar) and SITE_ORIGIN.
// Copy this folder with ../login.mjs and ../xcrypto.mjs next to it, then replace the session part with your own.
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { LoginStore, requestCode, requestLink, checkNeeds, WEB_WALLET } from '../login.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT ?? 8088);
const DOMAIN = process.env.SITE_DOMAIN ?? `localhost:${PORT}`;
const ORIGIN = process.env.SITE_ORIGIN ?? `http://${DOMAIN}`;
const NODE = process.env.XCHAIN_NODE ?? 'https://node.xchaincorex.com';
const WALLET = new URL(WEB_WALLET).origin;

const logins = new LoginStore({ domain: DOMAIN, callback: `${ORIGIN}/xchain/callback`, statement: 'Sign in to the example site' });
const sessions = new Map(); // session id → { address, nick } ; use your database here

const cookies = (req) => Object.fromEntries((req.headers.cookie ?? '').split(';').map((c) => c.trim().split('=')).filter((p) => p[0]));
const secure = ORIGIN.startsWith('https') ? '; Secure' : '';
const body = (req) => new Promise((ok, no) => {
  let s = '';
  req.on('data', (c) => { s += c; if (s.length > 64_000) { no(new Error('too large')); req.destroy(); } });
  req.on('end', () => { try { ok(JSON.parse(s || '{}')); } catch { ok({}); } }); // JSON or text/plain JSON
});
const FILES = {
  '/': [join(HERE, 'index.html'), 'text/html; charset=utf-8'],
  '/login.mjs': [join(HERE, '..', 'login.mjs'), 'text/javascript; charset=utf-8'],
  '/xcrypto.mjs': [join(HERE, '..', 'xcrypto.mjs'), 'text/javascript; charset=utf-8'],
};

createServer(async (req, res) => {
  const url = new URL(req.url, ORIGIN);
  const send = (code, data, headers = {}) => { res.writeHead(code, { 'content-type': 'application/json', 'cache-control': 'no-store', ...headers }); res.end(JSON.stringify(data)); };
  try {
    // the popup has to be able to talk back to this page: no 'same-origin' opener policy here
    if (req.method === 'GET' && FILES[url.pathname]) {
      const [file, type] = FILES[url.pathname];
      res.writeHead(200, { 'content-type': type, 'cross-origin-opener-policy': 'same-origin-allow-popups' });
      return res.end(readFileSync(file));
    }
    // 1. the page asks for a request; the key that can collect the result stays in an HttpOnly cookie
    if (req.method === 'POST' && url.pathname === '/xchain/start') {
      const { request, key } = logins.create();
      return send(200, { request, code: requestCode(request), link: requestLink(request) },
        { 'set-cookie': `xl=${key}; HttpOnly; SameSite=Lax; Path=/xchain${secure}; Max-Age=600` });
    }
    // 2. the proof arrives: from the page (web wallet popup) or straight from the console wallet
    if (url.pathname === '/xchain/callback') {
      const cors = { 'access-control-allow-origin': WALLET, 'access-control-allow-headers': 'content-type', 'access-control-allow-methods': 'POST' };
      if (req.method === 'OPTIONS') { res.writeHead(204, cors); return res.end(); }
      if (req.method !== 'POST') return send(405, { error: 'POST only' });
      const { proof } = await body(req);
      return send(200, await logins.submit(proof), cors);
    }
    // 3. the page polls; only the browser holding the key gets the result, once, as a session
    if (req.method === 'GET' && url.pathname.startsWith('/xchain/status/')) {
      const r = logins.take(url.pathname.slice('/xchain/status/'.length), cookies(req).xl);
      if (r.state !== 'signed') return send(200, r);
      let nick = null;
      try { nick = (await checkNeeds(r.address, null, { node: NODE })).nick ?? null; } catch { /* the node is optional for signing in */ }
      const sid = randomBytes(24).toString('hex');
      sessions.set(sid, { address: r.address, nick });
      return send(200, { state: 'signed', address: r.address, nick }, { 'set-cookie': `sid=${sid}; HttpOnly; SameSite=Lax; Path=/${secure}` });
    }
    if (req.method === 'GET' && url.pathname === '/me') return send(200, sessions.get(cookies(req).sid) ?? null);
    if (req.method === 'POST' && url.pathname === '/logout') { sessions.delete(cookies(req).sid); return send(200, { ok: true }, { 'set-cookie': 'sid=; Path=/; Max-Age=0' }); }
    send(404, { error: 'not found' });
  } catch (e) { send(500, { error: String(e.message ?? e) }); }
}).listen(PORT, () => console.log(`example site on ${ORIGIN} (domain ${DOMAIN}), port ${PORT}`));
