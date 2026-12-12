// Sign in with xchain: a site lets people sign in with their xchain account instead of an email and a
// password. One file next to xcrypto.mjs; works in browsers and in Node 20+. Zero dependencies.
// The full description is LOGIN.md.
//
// A site (the "relying party"):
//   const req = createRequest({ domain: 'shop.example', callback: 'https://shop.example/xchain/callback' });
//   show requestLink(req)  (a link for the web wallet)  or  `xchain login ${requestCode(req)}` (the console wallet)
//   proof arrives (postMessage from the web wallet, or POST { proof } to the callback)
//   const r = await verifyProof(proof, { domain: 'shop.example', request: req });   → { ok, address }
//   const who = await checkNeeds(r.address, req.need, { node });                    → { ok, nick, xpc, staked }
//
// A wallet:
//   const req = parseRequest(linkOrCode); const problem = requestProblem(req);
//   show req.domain, req.statement and req.need; on "yes": const proof = await account.signLogin(req)
//   deliverProof(req, proof)  (POST to the callback), or postMessage to the opener at originOf(req)
//
// What is signed: { kind: 'xchain/login', v: 1, domain, nonce, address, issuedAt } with the account's hybrid
// key (Ed25519 AND ML-DSA-87), under the prefix 'xchain/login/v1|'. The same proof format the chain's SDK
// (Account.signLogin) has always made, so existing sites keep working.

import { verifySig, canon, hash, addressOf, isAddress, randomBytes, toHex } from './xcrypto.mjs';

export const LOGIN_VERSION = 1;
export const WEB_WALLET = 'https://xchaincorex.com/login';
const MAX_TTL = 10 * 60_000;
const NEEDS = ['nick', 'minXpc', 'minStake'];
const UNIT = 1000; // 1 XPC = 1000 units

export const loginDigest = (m) => hash('xchain/login/v1|' + canon({ kind: m.kind, v: m.v, domain: m.domain, nonce: m.nonce, address: m.address, issuedAt: m.issuedAt }));

// ── requests ──

const b64u = (s) => (typeof Buffer !== 'undefined' ? Buffer.from(s, 'utf8').toString('base64url') : btoa(String.fromCharCode(...new TextEncoder().encode(s))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''));
const unb64u = (s) => {
  if (typeof Buffer !== 'undefined') return Buffer.from(s, 'base64url').toString('utf8');
  const b = atob(s.replace(/-/g, '+').replace(/_/g, '/'));
  return new TextDecoder().decode(Uint8Array.from(b, (c) => c.charCodeAt(0)));
};
const isLocal = (host) => /^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/.test(host) || /\.(localhost|test)(:\d+)?$/.test(host);

/**
 * A sign-in request.
 *   domain     the site's host as people see it in the address bar ("shop.example", "localhost:3000")
 *   callback   optional https URL on that same host; wallets POST { proof } there (console wallet, phone)
 *   statement  optional line the wallet shows ("Sign in to Shop"), at most 140 characters
 *   need       optional: { nick: true, minXpc: 100, minStake: 1000 } — what the account must have
 */
export function createRequest({ domain, callback, statement, need, ttlMs = 5 * 60_000, now = Date.now() } = {}) {
  const req = { kind: 'xchain/login-request', v: LOGIN_VERSION, domain: String(domain), nonce: toHex(randomBytes(24)), issuedAt: now, expiresAt: now + Math.min(ttlMs, MAX_TTL) };
  if (callback) req.callback = String(callback);
  if (statement) req.statement = String(statement);
  if (need && Object.keys(need).length) req.need = need;
  const p = requestProblem(req, { now });
  if (p) throw new Error(p);
  return req;
}

/** null, or why a wallet must refuse to sign this request */
export function requestProblem(req, { now = Date.now() } = {}) {
  if (!req || req.kind !== 'xchain/login-request' || req.v !== LOGIN_VERSION) return 'not an xchain sign-in request';
  if (typeof req.domain !== 'string' || !/^[a-z0-9.-]+(:\d{1,5})?$/.test(req.domain) || req.domain.length > 253) return 'the site name is not a plain host name';
  if (typeof req.nonce !== 'string' || !/^[0-9a-f]{32,96}$/.test(req.nonce)) return 'the request has no proper one-time code';
  if (!Number.isSafeInteger(req.issuedAt) || !Number.isSafeInteger(req.expiresAt) || req.expiresAt <= req.issuedAt || req.expiresAt - req.issuedAt > MAX_TTL) return 'the request has a wrong time window';
  if (now > req.expiresAt) return 'the request has expired: ask the site for a new one';
  if (req.issuedAt > now + 60_000) return 'the request is dated in the future: check this computer\'s clock';
  if (req.statement != null && (typeof req.statement !== 'string' || [...req.statement].length > 140 || /[\u0000-\u001f\u007f-\u009f​-‏‪-‮⁦-⁩]/.test(req.statement))) return 'the request text is too long or has invisible characters';
  if (req.callback != null) {
    let u; try { u = new URL(req.callback); } catch { return 'the reply address is not a URL'; }
    if (u.host !== req.domain) return `the reply address is not on ${req.domain}`;
    if (u.protocol !== 'https:' && !(u.protocol === 'http:' && isLocal(u.host))) return 'the reply address is not https';
    if (u.username || u.password) return 'the reply address carries a login';
  }
  if (req.need != null) {
    if (typeof req.need !== 'object' || Array.isArray(req.need)) return 'the requirements are not a list';
    for (const [k, v] of Object.entries(req.need)) {
      if (!NEEDS.includes(k)) return `unknown requirement "${k}"`;
      if (k === 'nick' ? v !== true : !(Number.isFinite(v) && v >= 0 && v <= 1e9)) return `requirement "${k}" has a wrong value`;
    }
  }
  return null;
}

/** where a web wallet sends the proof (postMessage target): the site's own origin */
export const originOf = (req) => `${isLocal(req.domain) ? 'http' : 'https'}://${req.domain}`;

/** the request as one copyable code: xl1.<base64url of the JSON> */
export const requestCode = (req) => 'xl1.' + b64u(JSON.stringify(req));
/** a link that opens the web wallet with the request */
export const requestLink = (req, wallet = WEB_WALLET) => `${wallet}#${requestCode(req)}`;

/** a request from a code, a wallet link, an xchain: link or the JSON itself */
export function parseRequest(text) {
  const t = String(text ?? '').trim();
  const m = t.match(/xl1\.([A-Za-z0-9_-]+)/);
  try { return JSON.parse(m ? unb64u(m[1]) : t); } catch { return null; }
}

/** a person-readable list of what the site asks for */
export function describeNeeds(need) {
  if (!need) return [];
  const out = [];
  if (need.nick) out.push('a @nick');
  if (need.minXpc) out.push(`at least ${Number(need.minXpc).toLocaleString('en-US')} XPC`);
  if (need.minStake) out.push(`at least ${Number(need.minStake).toLocaleString('en-US')} XPC staked`);
  return out;
}

// ── proofs ──

/** a proof the wallet signs for this request (the wallet calls account.signLogin(req) directly) */
export const proofFields = (req, address) => ({ kind: 'xchain/login', v: 1, domain: req.domain, nonce: req.nonce, address, issuedAt: req.issuedAt });

/**
 * → { ok: true, address } or { ok: false, error }
 *   domain    this site's host; a proof made for any other site is refused
 *   request   the request this site made (its nonce and time window are checked); or pass nonce + maxAgeMs
 * The site must still make sure each nonce is used once (see LoginStore).
 */
export async function verifyProof(proof, { domain, request, nonce, maxAgeMs = 5 * 60_000, now = Date.now() } = {}) {
  const p = proof ?? {};
  if (p.kind !== 'xchain/login' || p.v !== 1) return { ok: false, error: 'NOT_A_LOGIN_PROOF' };
  if (p.domain !== domain) return { ok: false, error: 'WRONG_DOMAIN' };
  if (request) {
    if (p.nonce !== request.nonce || p.issuedAt !== request.issuedAt) return { ok: false, error: 'WRONG_REQUEST' };
    if (now > request.expiresAt) return { ok: false, error: 'EXPIRED' };
  } else {
    if (nonce != null && p.nonce !== nonce) return { ok: false, error: 'WRONG_REQUEST' };
    if (!Number.isSafeInteger(p.issuedAt) || Math.abs(now - p.issuedAt) > maxAgeMs) return { ok: false, error: 'EXPIRED' };
  }
  if (!isAddress(p.address) || typeof p.pub !== 'string' || addressOf(p.pub) !== p.address) return { ok: false, error: 'KEY_ADDRESS_MISMATCH' };
  if (typeof p.u !== 'string' || !(await verifySig(p.pub, loginDigest(p), p.u))) return { ok: false, error: 'BAD_SIGNATURE' };
  return { ok: true, address: p.address };
}

/**
 * What the account is on the chain, and whether it meets the request's requirements.
 *   node   a node URL ("https://node.xchaincorex.com") or an async (path) => json
 * → { ok, address, nick, xpc, staked, missing: [] }
 */
export async function checkNeeds(address, need, { node = 'https://node.xchaincorex.com' } = {}) {
  const get = typeof node === 'function' ? node : async (path) => { const r = await fetch(node.replace(/\/+$/, '') + path, { signal: AbortSignal.timeout(10_000) }); if (!r.ok) throw new Error(`node answered ${r.status}`); return r.json(); };
  const a = await get(`/account/${address}`);
  const units = (list) => list.reduce((s, u) => s + u.ranges.reduce((t, [x, y]) => t + y - x + 1, 0), 0);
  const xpc = Number(a.count || 0) / UNIT, staked = units((a.unspent || []).filter((u) => u.lock)) / UNIT;
  const missing = [];
  if (need?.nick && !a.nick) missing.push('nick');
  if (need?.minXpc && xpc < need.minXpc) missing.push('minXpc');
  if (need?.minStake && staked < need.minStake) missing.push('minStake');
  return { ok: !missing.length, address, nick: a.nick || null, xpc, staked, missing };
}

// ── delivery ──

/**
 * POST the proof to the request's callback → the site's answer ({ ok } or { error }).
 * In a browser on another site (the web wallet), a callback without CORS for the wallet's origin cannot be
 * read: the proof is then sent as a plain-text body that needs no permission, and the answer is
 * { ok: true, unconfirmed: true }: the site has it, and its own page shows the result.
 */
export async function deliverProof(req, proof) {
  if (!req.callback) throw new Error('this request has no reply address: give the site the proof another way');
  const body = JSON.stringify({ proof });
  let r;
  try { r = await fetch(req.callback, { method: 'POST', headers: { 'content-type': 'application/json' }, body, signal: AbortSignal.timeout(20_000) }); }
  catch (e) {
    if (typeof window === 'undefined' || e?.name === 'TimeoutError') throw e;
    await fetch(req.callback, { method: 'POST', mode: 'no-cors', headers: { 'content-type': 'text/plain' }, body, signal: AbortSignal.timeout(20_000) });
    return { ok: true, unconfirmed: true };
  }
  const answer = await r.json().catch(() => ({}));
  if (!r.ok || answer.ok === false) throw new Error(answer.error || `the site answered ${r.status}`);
  return answer;
}

/**
 * In a browser on the site: open the web wallet in a popup and wait for the proof.
 * Resolves with the proof; rejects if the window is closed or the time runs out.
 * Browsers block a window opened after an await: when the request comes from the server, call
 * openWalletWindow() inside the click first and pass it as { win }.
 */
export const openWalletWindow = ({ width = 460, height = 720 } = {}) => window.open('about:blank', 'xchain-login', `popup,width=${width},height=${height}`);
export function signInWithPopup(req, { wallet = WEB_WALLET, width = 460, height = 720, win = null } = {}) {
  const w = win && !win.closed ? win : window.open('about:blank', 'xchain-login', `popup,width=${width},height=${height}`);
  if (w) w.location.href = requestLink(req, wallet);
  if (!w) return Promise.reject(new Error('the browser blocked the wallet window: allow pop-ups for this site'));
  const from = new URL(wallet).origin;
  return new Promise((resolve, reject) => {
    const done = (fn, v) => { clearInterval(watch); window.removeEventListener('message', on); fn(v); };
    const on = (e) => {
      if (e.origin !== from || e.data?.type !== 'xchain/login' || e.data.nonce !== req.nonce) return;
      if (e.data.error) done(reject, new Error(e.data.error)); else done(resolve, e.data.proof);
    };
    window.addEventListener('message', on);
    const watch = setInterval(() => { if (w.closed) done(reject, new Error('the wallet window was closed')); else if (Date.now() > req.expiresAt) { w.close(); done(reject, new Error('the request expired')); } }, 500);
  });
}

// ── a simple store for a site (one server; use a database for several) ──

/**
 * Keeps open requests and their state: open → signed (proof checked) → taken (session handed out).
 * The browser that made a request gets a secret `key` and only that key can collect the result, so a
 * proof POSTed to the callback signs in the browser that asked, not whoever learns the nonce.
 */
export class LoginStore {
  constructor({ domain, callback, statement, need, ttlMs = 5 * 60_000, max = 100_000 } = {}) { Object.assign(this, { domain, callback, statement, need, ttlMs, max }); this.open = new Map(); }
  // Audit 2026-12: old requests are dropped once a minute (from 1000 open ones) and whenever the store is full. Before,
  // the cleanup read a field that does not exist, so a full store could never be emptied and every sign-in failed.
  #sweep(now) {
    if (this.open.size < this.max && (this.open.size < 1000 || now - (this.swept ?? 0) < 60_000)) return;
    this.swept = now;
    for (const [n, e] of this.open) if (e.request.expiresAt < now) this.open.delete(n);
    if (this.open.size >= this.max) throw new Error('too many open sign-in requests');
  }
  /** → { request, key } : show the request to the person, keep the key in the browser (cookie or memory) */
  create(opts = {}) {
    const now = Date.now(); this.#sweep(now);
    const request = createRequest({ domain: this.domain, callback: this.callback, statement: this.statement, need: this.need, ttlMs: this.ttlMs, ...opts, now });
    const key = toHex(randomBytes(24));
    this.open.set(request.nonce, { request, key, state: 'open', address: null });
    return { request, key };
  }
  /** a proof arrives (callback or browser) → { ok, address } ; checks it and marks the request signed */
  async submit(proof) {
    const e = this.open.get(proof?.nonce);
    if (!e) return { ok: false, error: 'UNKNOWN_OR_EXPIRED' };
    if (e.state !== 'open') return { ok: false, error: 'ALREADY_SIGNED' };
    const v = await verifyProof(proof, { domain: this.domain, request: e.request });
    if (!v.ok) return v;
    e.state = 'signed'; e.address = v.address;
    return { ok: true, address: v.address };
  }
  /** the browser asks → { state: 'open' | 'signed' | 'expired', address } ; 'signed' is returned once */
  take(nonce, key) {
    const e = this.open.get(nonce);
    if (!e || e.key !== key) return { state: 'expired' };
    if (Date.now() > e.request.expiresAt && e.state === 'open') { this.open.delete(nonce); return { state: 'expired' }; }
    if (e.state !== 'signed') return { state: e.state };
    this.open.delete(nonce);
    return { state: 'signed', address: e.address };
  }
}
