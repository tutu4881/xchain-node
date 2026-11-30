// xchain SDK — server side for a website: "Sign in with xchain" (instead of email/password).
// Node ≥ 24 (OpenSSL 3.5 with ML-DSA). Zero dependencies.
//
//   import { Challenges, verifyLogin, issueSession, readSession } from './server.mjs';
//
// Flow:
//   1. browser asks GET /auth/challenge      → server: challenges.create()   → { domain, nonce, issuedAt }
//   2. browser: proof = await account.signLogin(challenge)
//   3. browser POST /auth/login { proof }    → server: challenges.consume(proof.nonce) && verifyLogin(proof, …)
//   4. server sets a session cookie: issueSession(address, SECRET)
// The server learns only the address (+ optional @nick from a node). No email, no password, nothing to leak.

import { createHash, createHmac, randomBytes, timingSafeEqual, verify, createPublicKey } from 'node:crypto';

const sha384 = (s) => createHash('sha384').update(s).digest('hex');
function canon(v) {
  if (Array.isArray(v)) return '[' + v.map(canon).join(',') + ']';
  if (v && typeof v === 'object') return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canon(v[k])).join(',') + '}';
  return JSON.stringify(v);
}
export const addressOf = (pub) => 'x' + sha384('xchain/address/v2/' + pub).slice(0, 48);
export const loginDigest = (m) => sha384('xchain/login/v1|' + canon({ kind: m.kind, v: m.v, domain: m.domain, nonce: m.nonce, address: m.address, issuedAt: m.issuedAt }));

// Hybrid signature check (Ed25519 AND ML-DSA-87 must both be valid) — same rule as the chain.
const ED_SPKI = Buffer.from('302a300506032b6570032100', 'hex');
const ML_SPKI = Buffer.from('30820a32300b060960864801650304031303820a2100', 'hex');
const hex = (s, n) => typeof s === 'string' && s.length === n && /^[0-9a-f]+$/.test(s);
export function verifySig(pub, zHex, uHex) {
  if (!hex(pub, 2 * (32 + 2592)) || !hex(zHex, 96) || !hex(uHex, 2 * (64 + 4627))) return false;
  try {
    const m = Buffer.from(zHex, 'hex');
    const ed = createPublicKey({ key: Buffer.concat([ED_SPKI, Buffer.from(pub.slice(0, 64), 'hex')]), format: 'der', type: 'spki' });
    const ml = createPublicKey({ key: Buffer.concat([ML_SPKI, Buffer.from(pub.slice(64), 'hex')]), format: 'der', type: 'spki' });
    return verify(null, m, ed, Buffer.from(uHex.slice(0, 128), 'hex')) && verify(null, m, ml, Buffer.from(uHex.slice(128), 'hex'));
  } catch { return false; }
}

// One-time challenges (in memory; use Redis/DB if you run several servers).
export class Challenges {
  constructor({ domain, ttlMs = 5 * 60_000, max = 100_000 }) { Object.assign(this, { domain, ttlMs, max }); this.open = new Map(); }
  create() {
    const now = Date.now();
    if (this.open.size >= this.max) for (const [n, t] of this.open) if (t < now - this.ttlMs) this.open.delete(n);
    if (this.open.size >= this.max) throw new Error('too many open challenges');
    const c = { domain: this.domain, nonce: randomBytes(24).toString('hex'), issuedAt: now };
    this.open.set(c.nonce, now);
    return c;
  }
  /** true once per nonce, only if issued here and not expired */
  consume(nonce) {
    const t = this.open.get(nonce);
    this.open.delete(nonce);
    return t !== undefined && Date.now() - t <= this.ttlMs;
  }
}

/** → { ok: true, address } or { ok: false, error } */
export function verifyLogin(proof, { domain, maxAgeMs = 5 * 60_000 }) {
  const p = proof ?? {};
  if (p.kind !== 'xchain/login' || p.v !== 1) return { ok: false, error: 'NOT_A_LOGIN_PROOF' };
  if (p.domain !== domain) return { ok: false, error: 'WRONG_DOMAIN' }; // proof made for another site can't be replayed here
  if (!Number.isSafeInteger(p.issuedAt) || Math.abs(Date.now() - p.issuedAt) > maxAgeMs) return { ok: false, error: 'EXPIRED' };
  if (typeof p.pub !== 'string' || addressOf(p.pub) !== p.address) return { ok: false, error: 'KEY_ADDRESS_MISMATCH' };
  if (!verifySig(p.pub, loginDigest(p), p.u)) return { ok: false, error: 'BAD_SIGNATURE' };
  return { ok: true, address: p.address };
}

// Stateless session token (HMAC-SHA384). secret: ≥ 32 random bytes kept on the server.
export function issueSession(address, secret, ttlMs = 30 * 24 * 3600_000) {
  const body = Buffer.from(JSON.stringify({ a: address, e: Date.now() + ttlMs })).toString('base64url');
  return body + '.' + createHmac('sha384', secret).update(body).digest('base64url');
}
export function readSession(token, secret) {
  const [body, mac] = String(token ?? '').split('.');
  if (!body || !mac) return null;
  const want = Buffer.from(createHmac('sha384', secret).update(body).digest('base64url'));
  const got = Buffer.from(mac);
  if (want.length !== got.length || !timingSafeEqual(want, got)) return null;
  try { const s = JSON.parse(Buffer.from(body, 'base64url').toString()); return s.e > Date.now() ? { address: s.a, expires: s.e } : null; } catch { return null; }
}
