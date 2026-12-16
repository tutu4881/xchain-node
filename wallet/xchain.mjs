#!/usr/bin/env node
// xchain 1.3.0 — the console wallet in one file (app + SDK). Built by tools/pack-cli.mjs; the sources are app/ and sdk/.
import { readFileSync, writeFileSync, mkdirSync, existsSync, readdirSync, renameSync, rmSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { emitKeypressEvents, createInterface } from 'node:readline';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import * as __node_os from 'node:os';
import * as __node_fs from 'node:fs';
import * as __node_path from 'node:path';
import * as __node_readline from 'node:readline';

const __mlkem = (() => {
// xchain SDK · ML-KEM-1024 (FIPS 203) in plain JavaScript, for browsers (WebCrypto has no ML-KEM).
// No dependencies. Checked against Node's own ML-KEM-1024 in test (sdk/mlkem.test.mjs): the same keys from the same
// seed, and secrets agree both ways.
//
//   const { ek, dk } = mlkemKeygen(seed64)        seed64 = d ‖ z (64 bytes); ek 1568 bytes, dk 3168 bytes
//   const { key, ct } = mlkemEncaps(ek, m32?)     key 32 bytes, ct 1568 bytes (m32 — only for tests)
//   const key = mlkemDecaps(dk, ct)               the same 32 bytes (or a pseudo-random key if ct was changed)

const Q = 3329, N = 256, K = 4, ETA1 = 2, ETA2 = 2, DU = 11, DV = 5;
const MLKEM_EK = 384 * K + 32;          // 1568
const MLKEM_DK = 768 * K + 96;          // 3168
const MLKEM_CT = 32 * (DU * K + DV);    // 1568

// ───────────── Keccak (SHA3-256, SHA3-512, SHAKE128, SHAKE256) ─────────────
const RC = ('0000000000000001 0000000000008082 800000000000808a 8000000080008000 000000000000808b 0000000080000001 8000000080008081 8000000000008009 ' +
  '000000000000008a 0000000000000088 0000000080008009 000000008000000a 000000008000808b 800000000000008b 8000000000008089 8000000000008003 ' +
  '8000000000008002 8000000000000080 000000000000800a 800000008000000a 8000000080008081 8000000000008080 0000000080000001 8000000080008008')
  .split(' ').map((h) => [parseInt(h.slice(8), 16) | 0, parseInt(h.slice(0, 8), 16) | 0]);
const ROT = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];
const KC = new Int32Array(10), KB = new Int32Array(50);
function keccakF(s) {
  for (let round = 0; round < 24; round++) {
    for (let x = 0; x < 5; x++) {
      KC[2 * x] = s[2 * x] ^ s[2 * x + 10] ^ s[2 * x + 20] ^ s[2 * x + 30] ^ s[2 * x + 40];
      KC[2 * x + 1] = s[2 * x + 1] ^ s[2 * x + 11] ^ s[2 * x + 21] ^ s[2 * x + 31] ^ s[2 * x + 41];
    }
    for (let x = 0; x < 5; x++) {
      const a = (x + 1) % 5, b = (x + 4) % 5;
      const lo = KC[2 * a], hi = KC[2 * a + 1];
      const dl = KC[2 * b] ^ ((lo << 1) | (hi >>> 31));
      const dh = KC[2 * b + 1] ^ ((hi << 1) | (lo >>> 31));
      for (let y = 0; y < 25; y += 5) { s[2 * (x + y)] ^= dl; s[2 * (x + y) + 1] ^= dh; }
    }
    for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) {
      const i = x + 5 * y, r = ROT[i];
      const lo = s[2 * i], hi = s[2 * i + 1];
      let nl, nh;
      if (r === 0) { nl = lo; nh = hi; }
      else if (r < 32) { nl = (lo << r) | (hi >>> (32 - r)); nh = (hi << r) | (lo >>> (32 - r)); }
      else if (r === 32) { nl = hi; nh = lo; }
      else { const m = r - 32; nl = (hi << m) | (lo >>> (32 - m)); nh = (lo << m) | (hi >>> (32 - m)); }
      const j = y + 5 * ((2 * x + 3 * y) % 5);
      KB[2 * j] = nl; KB[2 * j + 1] = nh;
    }
    for (let y = 0; y < 25; y += 5) for (let x = 0; x < 5; x++) {
      const i = x + y, i1 = ((x + 1) % 5) + y, i2 = ((x + 2) % 5) + y;
      s[2 * i] = KB[2 * i] ^ (~KB[2 * i1] & KB[2 * i2]);
      s[2 * i + 1] = KB[2 * i + 1] ^ (~KB[2 * i1 + 1] & KB[2 * i2 + 1]);
    }
    s[0] ^= RC[round][0]; s[1] ^= RC[round][1];
  }
}
class Keccak {
  constructor(rate, pad) { this.rate = rate; this.pad = pad; this.s = new Int32Array(50); this.pos = 0; this.out = false; }
  #x(j, b) { this.s[2 * (j >> 3) + ((j & 7) >> 2)] ^= b << (8 * (j & 3)); }
  update(bytes) {
    for (const b of bytes) { this.#x(this.pos++, b); if (this.pos === this.rate) { keccakF(this.s); this.pos = 0; } }
    return this;
  }
  read(n) {
    if (!this.out) { this.#x(this.pos, this.pad); this.#x(this.rate - 1, 0x80); keccakF(this.s); this.pos = 0; this.out = true; }
    const r = new Uint8Array(n);
    for (let k = 0; k < n; k++) {
      if (this.pos === this.rate) { keccakF(this.s); this.pos = 0; }
      const j = this.pos++;
      r[k] = (this.s[2 * (j >> 3) + ((j & 7) >> 2)] >>> (8 * (j & 3))) & 255;
    }
    return r;
  }
}
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let p = 0; for (const x of a) { o.set(x, p); p += x.length; } return o; };
const sha3_256 = (m) => new Keccak(136, 0x06).update(m).read(32);
const sha3_512 = (m) => new Keccak(72, 0x06).update(m).read(64);
const shake256 = (m, n) => new Keccak(136, 0x1f).update(m).read(n);
const H = sha3_256, G = (m) => { const o = sha3_512(m); return [o.subarray(0, 32), o.subarray(32)]; };
const J = (m) => shake256(m, 32);
const PRF = (s, b, eta) => shake256(cat(s, [b]), 64 * eta);

// ───────────── arithmetic mod q, NTT ─────────────
const mod = (a) => { const r = a % Q; return r < 0 ? r + Q : r; };
const bitrev7 = (i) => { let r = 0; for (let k = 0; k < 7; k++) r |= ((i >> k) & 1) << (6 - k); return r; };
const pow = (b, e) => { let r = 1; b = mod(b); while (e > 0) { if (e & 1) r = (r * b) % Q; b = (b * b) % Q; e >>= 1; } return r; };
const ZETAS = Array.from({ length: 128 }, (_, i) => pow(17, bitrev7(i)));
const GAMMAS = Array.from({ length: 128 }, (_, i) => pow(17, 2 * bitrev7(i) + 1));
const F128 = 3303; // 128^-1 mod q

function ntt(f) {
  const a = Int32Array.from(f);
  let i = 1;
  for (let len = 128; len >= 2; len >>= 1) {
    for (let start = 0; start < 256; start += 2 * len) {
      const z = ZETAS[i++];
      for (let j = start; j < start + len; j++) { const t = (z * a[j + len]) % Q; a[j + len] = mod(a[j] - t); a[j] = (a[j] + t) % Q; }
    }
  }
  return a;
}
function invNtt(f) {
  const a = Int32Array.from(f);
  let i = 127;
  for (let len = 2; len <= 128; len <<= 1) {
    for (let start = 0; start < 256; start += 2 * len) {
      const z = ZETAS[i--];
      for (let j = start; j < start + len; j++) { const t = a[j]; a[j] = (t + a[j + len]) % Q; a[j + len] = (z * mod(a[j + len] - t)) % Q; }
    }
  }
  for (let j = 0; j < 256; j++) a[j] = (a[j] * F128) % Q;
  return a;
}
function mulNtt(f, g) {
  const h = new Int32Array(256);
  for (let i = 0; i < 128; i++) {
    const a0 = f[2 * i], a1 = f[2 * i + 1], b0 = g[2 * i], b1 = g[2 * i + 1], gm = GAMMAS[i];
    h[2 * i] = (a0 * b0 + ((a1 * b1) % Q) * gm) % Q;
    h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q;
  }
  return h;
}
const add = (f, g) => { const h = new Int32Array(256); for (let i = 0; i < 256; i++) h[i] = (f[i] + g[i]) % Q; return h; };
const sub = (f, g) => { const h = new Int32Array(256); for (let i = 0; i < 256; i++) h[i] = mod(f[i] - g[i]); return h; };

// ───────────── sampling, encoding, compression ─────────────
function sampleNtt(seed34) {
  const x = new Keccak(168, 0x1f).update(seed34);
  const a = new Int32Array(256);
  let j = 0;
  while (j < 256) {
    const c = x.read(3);
    const d1 = c[0] + 256 * (c[1] & 15), d2 = (c[1] >> 4) + 16 * c[2];
    if (d1 < Q) a[j++] = d1;
    if (d2 < Q && j < 256) a[j++] = d2;
  }
  return a;
}
function cbd(bytes, eta) {
  const f = new Int32Array(256);
  const bit = (k) => (bytes[k >> 3] >> (k & 7)) & 1;
  for (let i = 0; i < 256; i++) {
    let x = 0, y = 0;
    for (let j = 0; j < eta; j++) { x += bit(2 * i * eta + j); y += bit(2 * i * eta + eta + j); }
    f[i] = mod(x - y);
  }
  return f;
}
function encode(f, d) {
  const out = new Uint8Array(32 * d);
  let acc = 0, bits = 0, o = 0;
  for (let i = 0; i < 256; i++) {
    acc |= f[i] << bits; bits += d;
    while (bits >= 8) { out[o++] = acc & 255; acc >>>= 8; bits -= 8; }
  }
  return out;
}
function decode(b, d) {
  const f = new Int32Array(256);
  const m = d === 12 ? Q : 1 << d;
  let acc = 0, bits = 0, o = 0;
  for (let i = 0; i < 256; i++) {
    while (bits < d) { acc |= b[o++] << bits; bits += 8; }
    f[i] = (acc & ((1 << d) - 1)) % m; acc >>>= d; bits -= d;
  }
  return f;
}
const compress = (f, d) => f.map((x) => Math.floor((x * (1 << d) + (Q >> 1)) / Q) % (1 << d));
const decompress = (f, d) => f.map((y) => Math.floor((y * Q + (1 << (d - 1))) / (1 << d)));

// ───────────── K-PKE ─────────────
function matrixA(rho, transposed) {
  const A = [];
  for (let i = 0; i < K; i++) { A.push([]); for (let j = 0; j < K; j++) A[i].push(sampleNtt(cat(rho, transposed ? [i, j] : [j, i]))); }
  return A;
}
function pkeKeygen(d) {
  const [rho, sigma] = G(cat(d, [K]));
  const A = matrixA(rho, false);
  let n = 0;
  const s = [], e = [];
  for (let i = 0; i < K; i++) s.push(ntt(cbd(PRF(sigma, n++, ETA1), ETA1)));
  for (let i = 0; i < K; i++) e.push(ntt(cbd(PRF(sigma, n++, ETA1), ETA1)));
  const t = [];
  for (let i = 0; i < K; i++) { let acc = e[i]; for (let j = 0; j < K; j++) acc = add(acc, mulNtt(A[i][j], s[j])); t.push(acc); }
  return { ek: cat(...t.map((x) => encode(x, 12)), rho), dk: cat(...s.map((x) => encode(x, 12))) };
}
function pkeEncrypt(ek, m, r) {
  const t = [];
  for (let i = 0; i < K; i++) t.push(decode(ek.subarray(384 * i, 384 * (i + 1)), 12));
  const rho = ek.subarray(384 * K);
  const At = matrixA(rho, true);
  let n = 0;
  const y = [], e1 = [];
  for (let i = 0; i < K; i++) y.push(ntt(cbd(PRF(r, n++, ETA1), ETA1)));
  for (let i = 0; i < K; i++) e1.push(cbd(PRF(r, n++, ETA2), ETA2));
  const e2 = cbd(PRF(r, n++, ETA2), ETA2);
  const u = [];
  for (let i = 0; i < K; i++) { let acc = new Int32Array(256); for (let j = 0; j < K; j++) acc = add(acc, mulNtt(At[i][j], y[j])); u.push(add(invNtt(acc), e1[i])); }
  const mu = decompress(decode(m, 1), 1);
  let v = new Int32Array(256);
  for (let i = 0; i < K; i++) v = add(v, mulNtt(t[i], y[i]));
  v = add(add(invNtt(v), e2), mu);
  return cat(...u.map((x) => encode(compress(x, DU), DU)), encode(compress(v, DV), DV));
}
function pkeDecrypt(dk, c) {
  const u = [];
  for (let i = 0; i < K; i++) u.push(decompress(decode(c.subarray(32 * DU * i, 32 * DU * (i + 1)), DU), DU));
  const v = decompress(decode(c.subarray(32 * DU * K), DV), DV);
  let w = new Int32Array(256);
  for (let i = 0; i < K; i++) w = add(w, mulNtt(decode(dk.subarray(384 * i, 384 * (i + 1)), 12), ntt(u[i])));
  return encode(compress(sub(v, invNtt(w)), 1), 1);
}

// ───────────── ML-KEM-1024 ─────────────
const rand = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));

function mlkemKeygen(seed = rand(64)) {
  if (!(seed instanceof Uint8Array) || seed.length !== 64) throw new Error('ML-KEM seed: 64 bytes (d ‖ z)');
  const d = seed.subarray(0, 32), z = seed.subarray(32, 64);
  const { ek, dk } = pkeKeygen(d);
  return { ek, dk: cat(dk, ek, H(ek), z) };
}

// The encapsulation key check of FIPS 203 (§7.2): every coefficient must be < q.
function mlkemCheckEk(ek) {
  if (!(ek instanceof Uint8Array) || ek.length !== MLKEM_EK) return false;
  for (let i = 0; i < K; i++) {
    const part = ek.subarray(384 * i, 384 * (i + 1));
    const f = decode(part, 12);
    const again = encode(f, 12);
    for (let j = 0; j < 384; j++) if (again[j] !== part[j]) return false;
  }
  return true;
}

// The decapsulation key check of FIPS 203 (§7.3): the right length, and the hash stored inside matches the key inside.
function mlkemCheckDk(dk) {
  if (!(dk instanceof Uint8Array) || dk.length !== MLKEM_DK) return false;
  const h = H(dk.subarray(384 * K, 768 * K + 32)), stored = dk.subarray(768 * K + 32, 768 * K + 64);
  let diff = 0;
  for (let i = 0; i < 32; i++) diff |= h[i] ^ stored[i];
  return diff === 0;
}

function mlkemEncaps(ek, m = rand(32)) {
  if (!mlkemCheckEk(ek)) throw new Error('bad ML-KEM-1024 encapsulation key');
  const [key, r] = G(cat(m, H(ek)));
  return { key: Uint8Array.from(key), ct: pkeEncrypt(ek, m, r) };
}

function mlkemDecaps(dk, ct) {
  if (!(dk instanceof Uint8Array) || dk.length !== MLKEM_DK || !(ct instanceof Uint8Array) || ct.length !== MLKEM_CT) throw new Error('bad ML-KEM-1024 key or ciphertext');
  const dkPke = dk.subarray(0, 384 * K), ek = dk.subarray(384 * K, 768 * K + 32), h = dk.subarray(768 * K + 32, 768 * K + 64), z = dk.subarray(768 * K + 64);
  const m = pkeDecrypt(dkPke, ct);
  const [key, r] = G(cat(m, h));
  const bad = J(cat(z, ct));
  const again = pkeEncrypt(ek, m, r);
  let diff = 0;
  for (let i = 0; i < ct.length; i++) diff |= again[i] ^ ct[i];
  const ok = diff === 0 ? 1 : 0; // constant-time choice between the two keys
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = (key[i] & -ok) | (bad[i] & (ok - 1));
  return out;
}

return { MLKEM_EK, MLKEM_DK, MLKEM_CT, sha3_256, sha3_512, mlkemKeygen, mlkemCheckEk, mlkemCheckDk, mlkemEncaps, mlkemDecaps };
})();

const __xcrypto = (() => {
// xchain · cryptography for the BROWSER (and Node — for checks). No third-party libraries.
//
// Browsers can do SHA and Ed25519 (WebCrypto), but NOT ML-DSA. So here:
//   • SHA-384/512 — our own (synchronous: needed for proof of work, thousands of hashes in a row)
//   • SHAKE128/256 (Keccak) — our own
//   • ML-DSA-87 (FIPS 204): keys from a seed and signing — our own; Ed25519 — WebCrypto
//   • 24 words, «2 of 3» parts (Shamir), key file (PBKDF2 + AES-GCM, WebCrypto)
//   • building X, work and nick claims — as in the Node wallet
// Everything is checked against the node: web/selftest.mjs (keys must match byte for byte, signatures must be accepted by the node).
// The secret never leaves the device: the site and the node see only the address and signed X.

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const utf8 = (s) => enc.encode(s);
const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const fromHex = (h) => Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));
const concat = (...a) => { const out = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let o = 0; for (const x of a) { out.set(x, o); o += x.length; } return out; };
const randomBytes = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));

// ═════════════ SHA-512 / SHA-384 ═════════════

const K512 = (
  '428a2f98d728ae22 7137449123ef65cd b5c0fbcfec4d3b2f e9b5dba58189dbbc 3956c25bf348b538 59f111f1b605d019 923f82a4af194f9b ab1c5ed5da6d8118 ' +
  'd807aa98a3030242 12835b0145706fbe 243185be4ee4b28c 550c7dc3d5ffb4e2 72be5d74f27b896f 80deb1fe3b1696b1 9bdc06a725c71235 c19bf174cf692694 ' +
  'e49b69c19ef14ad2 efbe4786384f25e3 0fc19dc68b8cd5b5 240ca1cc77ac9c65 2de92c6f592b0275 4a7484aa6ea6e483 5cb0a9dcbd41fbd4 76f988da831153b5 ' +
  '983e5152ee66dfab a831c66d2db43210 b00327c898fb213f bf597fc7beef0ee4 c6e00bf33da88fc2 d5a79147930aa725 06ca6351e003826f 142929670a0e6e70 ' +
  '27b70a8546d22ffc 2e1b21385c26c926 4d2c6dfc5ac42aed 53380d139d95b3df 650a73548baf63de 766a0abb3c77b2a8 81c2c92e47edaee6 92722c851482353b ' +
  'a2bfe8a14cf10364 a81a664bbc423001 c24b8b70d0f89791 c76c51a30654be30 d192e819d6ef5218 d69906245565a910 f40e35855771202a 106aa07032bbd1b8 ' +
  '19a4c116b8d2d0c8 1e376c085141ab53 2748774cdf8eeb99 34b0bcb5e19b48a8 391c0cb3c5c95a63 4ed8aa4ae3418acb 5b9cca4f7763e373 682e6ff3d6b2b8a3 ' +
  '748f82ee5defb2fc 78a5636f43172f60 84c87814a1f0ab72 8cc702081a6439ec 90befffa23631e28 a4506cebde82bde9 bef9a3f7b2c67915 c67178f2e372532b ' +
  'ca273eceea26619c d186b8c721c0c207 eada7dd6cde0eb1e f57d4f7fee6ed178 06f067aa72176fba 0a637dc5a2c898a6 113f9804bef90dae 1b710b35131c471b ' +
  '28db77f523047d84 32caab7b40c72493 3c9ebe0a15c9bebc 431d67c49c100d4c 4cc5d4becb3e42b6 597f299cfc657e2a 5fcb6fab3ad6faec 6c44198c4a475817'
).split(' ').flatMap((h) => [parseInt(h.slice(0, 8), 16) | 0, parseInt(h.slice(8), 16) | 0]);
const IV512 = '6a09e667f3bcc908 bb67ae8584caa73b 3c6ef372fe94f82b a54ff53a5f1d36f1 510e527fade682d1 9b05688c2b3e6c1f 1f83d9abfb41bd6b 5be0cd19137e2179'
  .split(' ').flatMap((h) => [parseInt(h.slice(0, 8), 16) | 0, parseInt(h.slice(8), 16) | 0]);
const IV384 = 'cbbb9d5dc1059ed8 629a292a367cd507 9159015a3070dd17 152fecd8f70e5939 67332667ffc00b31 8eb44a8768581511 db0c2e0d64f98fa7 47b5481dbefa4fa4'
  .split(' ').flatMap((h) => [parseInt(h.slice(0, 8), 16) | 0, parseInt(h.slice(8), 16) | 0]);

const W = new Int32Array(160);
const TWO32 = 4294967296;

function sha512core(msg, iv, outLen) {
  const L = msg.length;
  const total = Math.ceil((L + 17) / 128) * 128;
  const buf = new Uint8Array(total);
  buf.set(msg);
  buf[L] = 0x80;
  const bits = L * 8;
  const dv = new DataView(buf.buffer);
  dv.setUint32(total - 8, Math.floor(bits / TWO32));
  dv.setUint32(total - 4, bits >>> 0);
  const H = Int32Array.from(iv);
  for (let off = 0; off < total; off += 128) {
    for (let t = 0; t < 32; t++) W[t] = dv.getInt32(off + 4 * t);
    for (let t = 16; t < 80; t++) {
      let xh = W[2 * (t - 15)], xl = W[2 * (t - 15) + 1];
      const s0h = ((xh >>> 1) | (xl << 31)) ^ ((xh >>> 8) | (xl << 24)) ^ (xh >>> 7);
      const s0l = ((xl >>> 1) | (xh << 31)) ^ ((xl >>> 8) | (xh << 24)) ^ ((xl >>> 7) | (xh << 25));
      xh = W[2 * (t - 2)]; xl = W[2 * (t - 2) + 1];
      const s1h = ((xh >>> 19) | (xl << 13)) ^ ((xl >>> 29) | (xh << 3)) ^ (xh >>> 6);
      const s1l = ((xl >>> 19) | (xh << 13)) ^ ((xh >>> 29) | (xl << 3)) ^ ((xl >>> 6) | (xh << 26));
      const lo = (s1l >>> 0) + (W[2 * (t - 7) + 1] >>> 0) + (s0l >>> 0) + (W[2 * (t - 16) + 1] >>> 0);
      W[2 * t] = (s1h + W[2 * (t - 7)] + s0h + W[2 * (t - 16)] + Math.floor(lo / TWO32)) | 0;
      W[2 * t + 1] = lo | 0;
    }
    let [ah, al, bh, bl, ch, cl, dh, dl, eh, el, fh, fl, gh, gl, hh, hl] = H;
    for (let t = 0; t < 80; t++) {
      const S1h = ((eh >>> 14) | (el << 18)) ^ ((eh >>> 18) | (el << 14)) ^ ((el >>> 9) | (eh << 23));
      const S1l = ((el >>> 14) | (eh << 18)) ^ ((el >>> 18) | (eh << 14)) ^ ((eh >>> 9) | (el << 23));
      const chh = (eh & fh) ^ (~eh & gh), chl = (el & fl) ^ (~el & gl);
      const t1l = (hl >>> 0) + (S1l >>> 0) + (chl >>> 0) + (K512[2 * t + 1] >>> 0) + (W[2 * t + 1] >>> 0);
      const t1h = (hh + S1h + chh + K512[2 * t] + W[2 * t] + Math.floor(t1l / TWO32)) | 0;
      const S0h = ((ah >>> 28) | (al << 4)) ^ ((al >>> 2) | (ah << 30)) ^ ((al >>> 7) | (ah << 25));
      const S0l = ((al >>> 28) | (ah << 4)) ^ ((ah >>> 2) | (al << 30)) ^ ((ah >>> 7) | (al << 25));
      const mjh = (ah & bh) ^ (ah & ch) ^ (bh & ch), mjl = (al & bl) ^ (al & cl) ^ (bl & cl);
      const t2l = (S0l >>> 0) + (mjl >>> 0);
      const t2h = (S0h + mjh + Math.floor(t2l / TWO32)) | 0;
      hh = gh; hl = gl; gh = fh; gl = fl; fh = eh; fl = el;
      const el2 = (dl >>> 0) + ((t1l | 0) >>> 0);
      eh = (dh + t1h + Math.floor(el2 / TWO32)) | 0; el = el2 | 0;
      dh = ch; dl = cl; ch = bh; cl = bl; bh = ah; bl = al;
      const al2 = ((t1l | 0) >>> 0) + ((t2l | 0) >>> 0);
      ah = (t1h + t2h + Math.floor(al2 / TWO32)) | 0; al = al2 | 0;
    }
    const v = [ah, al, bh, bl, ch, cl, dh, dl, eh, el, fh, fl, gh, gl, hh, hl];
    for (let k = 0; k < 16; k += 2) {
      const lo = (H[k + 1] >>> 0) + (v[k + 1] >>> 0);
      H[k] = (H[k] + v[k] + Math.floor(lo / TWO32)) | 0;
      H[k + 1] = lo | 0;
    }
  }
  const out = new Uint8Array(64);
  const ov = new DataView(out.buffer);
  for (let k = 0; k < 16; k++) ov.setInt32(4 * k, H[k]);
  return out.subarray(0, outLen);
}

const asBytes = (m) => (typeof m === 'string' ? utf8(m) : m);
const sha512 = (m) => sha512core(asBytes(m), IV512, 64);
const sha384 = (m) => sha512core(asBytes(m), IV384, 48);
const hash = (s) => toHex(sha384(s)); // like hash() in src/crypto.mjs

// ═════════════ Keccak / SHAKE ═════════════

const RC = ('0000000000000001 0000000000008082 800000000000808a 8000000080008000 000000000000808b 0000000080000001 8000000080008081 8000000000008009 ' +
  '000000000000008a 0000000000000088 0000000080008009 000000008000000a 000000008000808b 800000000000008b 8000000000008089 8000000000008003 ' +
  '8000000000008002 8000000000000080 000000000000800a 800000008000000a 8000000080008081 8000000000008080 0000000080000001 8000000080008008')
  .split(' ').map((h) => [parseInt(h.slice(8), 16) | 0, parseInt(h.slice(0, 8), 16) | 0]); // [lo, hi]
const ROT = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];
const KC = new Int32Array(10), KB = new Int32Array(50);

function keccakF(s) {
  for (let round = 0; round < 24; round++) {
    for (let x = 0; x < 5; x++) {
      KC[2 * x] = s[2 * x] ^ s[2 * x + 10] ^ s[2 * x + 20] ^ s[2 * x + 30] ^ s[2 * x + 40];
      KC[2 * x + 1] = s[2 * x + 1] ^ s[2 * x + 11] ^ s[2 * x + 21] ^ s[2 * x + 31] ^ s[2 * x + 41];
    }
    for (let x = 0; x < 5; x++) {
      const a = (x + 1) % 5, b = (x + 4) % 5;
      const lo = KC[2 * a], hi = KC[2 * a + 1];
      const dl = KC[2 * b] ^ ((lo << 1) | (hi >>> 31));
      const dh = KC[2 * b + 1] ^ ((hi << 1) | (lo >>> 31));
      for (let y = 0; y < 25; y += 5) { s[2 * (x + y)] ^= dl; s[2 * (x + y) + 1] ^= dh; }
    }
    for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) {
      const i = x + 5 * y, r = ROT[i];
      const lo = s[2 * i], hi = s[2 * i + 1];
      let nl, nh;
      if (r === 0) { nl = lo; nh = hi; }
      else if (r < 32) { nl = (lo << r) | (hi >>> (32 - r)); nh = (hi << r) | (lo >>> (32 - r)); }
      else if (r === 32) { nl = hi; nh = lo; }
      else { const m = r - 32; nl = (hi << m) | (lo >>> (32 - m)); nh = (lo << m) | (hi >>> (32 - m)); }
      const j = y + 5 * ((2 * x + 3 * y) % 5);
      KB[2 * j] = nl; KB[2 * j + 1] = nh;
    }
    for (let y = 0; y < 25; y += 5) for (let x = 0; x < 5; x++) {
      const i = x + y, i1 = ((x + 1) % 5) + y, i2 = ((x + 2) % 5) + y;
      s[2 * i] = KB[2 * i] ^ (~KB[2 * i1] & KB[2 * i2]);
      s[2 * i + 1] = KB[2 * i + 1] ^ (~KB[2 * i1 + 1] & KB[2 * i2 + 1]);
    }
    s[0] ^= RC[round][0]; s[1] ^= RC[round][1];
  }
}

class Shake {
  constructor(bits) { this.rate = bits === 128 ? 168 : 136; this.s = new Int32Array(50); this.pos = 0; this.out = false; }
  #x(j, b) { this.s[2 * (j >> 3) + ((j & 7) >> 2)] ^= b << (8 * (j & 3)); }
  update(bytes) {
    for (const b of bytes) { this.#x(this.pos++, b); if (this.pos === this.rate) { keccakF(this.s); this.pos = 0; } }
    return this;
  }
  read(n) {
    if (!this.out) { this.#x(this.pos, 0x1f); this.#x(this.rate - 1, 0x80); keccakF(this.s); this.pos = 0; this.out = true; }
    const r = new Uint8Array(n);
    for (let k = 0; k < n; k++) {
      if (this.pos === this.rate) { keccakF(this.s); this.pos = 0; }
      const j = this.pos++;
      r[k] = (this.s[2 * (j >> 3) + ((j & 7) >> 2)] >>> (8 * (j & 3))) & 255;
    }
    return r;
  }
}
const shake256 = (bytes, n) => new Shake(256).update(bytes).read(n);
const shake128 = (bytes, n) => new Shake(128).update(bytes).read(n);

// ═════════════ ML-DSA-87 (FIPS 204) ═════════════

const Q = 8380417, N = 256, K = 8, L = 7, TAU = 60, BETA = 120, G1 = 1 << 19, G2 = (Q - 1) / 32, OMEGA = 75, D = 13;
const mulq = (a, b) => (a * b) % Q;
const modq = (a) => ((a % Q) + Q) % Q;
const ZETAS = (() => {
  const z = new Array(256);
  const brv = (k) => { let r = 0; for (let i = 0; i < 8; i++) r |= ((k >> i) & 1) << (7 - i); return r; };
  for (let k = 0; k < 256; k++) { let e = brv(k), p = 1, b = 1753; while (e) { if (e & 1) p = mulq(p, b); b = mulq(b, b); e >>= 1; } z[k] = p; }
  return z;
})();

function ntt(a) {
  a = Array.from(a);
  let m = 0;
  for (let len = 128; len >= 1; len >>= 1) for (let st = 0; st < 256; st += 2 * len) {
    const z = ZETAS[++m];
    for (let j = st; j < st + len; j++) { const t = mulq(z, a[j + len]); a[j + len] = (a[j] - t + Q) % Q; a[j] = (a[j] + t) % Q; }
  }
  return a;
}
function invntt(a) {
  a = Array.from(a);
  let m = 256;
  for (let len = 1; len < 256; len <<= 1) for (let st = 0; st < 256; st += 2 * len) {
    const z = Q - ZETAS[--m];
    for (let j = st; j < st + len; j++) { const t = a[j]; a[j] = (t + a[j + len]) % Q; a[j + len] = mulq(z, (t - a[j + len] + Q) % Q); }
  }
  return a.map((x) => mulq(x, 8347681));
}
const pmul = (a, b) => a.map((x, i) => mulq(x, b[i]));
const padd = (a, b) => a.map((x, i) => (x + b[i]) % Q);
const psub = (a, b) => a.map((x, i) => (x - b[i] + Q) % Q);
const centered = (x) => (x > (Q - 1) / 2 ? x - Q : x);
const inf = (p) => p.reduce((m, x) => Math.max(m, Math.abs(centered(x))), 0);
const le2 = (v) => Uint8Array.of(v & 255, v >> 8);

function packBits(vals, bits) {
  const out = new Uint8Array((vals.length * bits) / 8);
  let acc = 0, n = 0, o = 0;
  for (const v of vals) { acc += v * 2 ** n; n += bits; while (n >= 8) { out[o++] = acc & 255; acc = Math.floor(acc / 256); n -= 8; } }
  return out;
}
function unpackBits(bytes, bits, count) {
  const out = new Array(count);
  let acc = 0, n = 0, i = 0;
  for (let k = 0; k < count; k++) {
    while (n < bits) { acc += bytes[i++] * 2 ** n; n += 8; }
    out[k] = acc % 2 ** bits; acc = Math.floor(acc / 2 ** bits); n -= bits;
  }
  return out;
}

function rejNTT(seed) {
  const g = new Shake(128).update(seed);
  const a = [];
  while (a.length < N) { const b = g.read(3); const z = b[0] + 256 * b[1] + 65536 * (b[2] & 127); if (z < Q) a.push(z); }
  return a;
}
function rejBounded(seed) {
  const h = new Shake(256).update(seed);
  const a = [];
  while (a.length < N) {
    const z = h.read(1)[0];
    for (const b of [z & 15, z >> 4]) if (b < 15 && a.length < N) a.push(modq(2 - (b % 5)));
  }
  return a;
}
function decompose(r) {
  let r0 = r % (2 * G2);
  if (r0 > G2) r0 -= 2 * G2;
  if (r - r0 === Q - 1) return [0, r0 - 1];
  return [(r - r0) / (2 * G2), r0];
}
function sampleInBall(rho) {
  const h = new Shake(256).update(rho);
  const s = h.read(8);
  const c = new Array(N).fill(0);
  for (let i = N - TAU; i < N; i++) {
    let j;
    do { j = h.read(1)[0]; } while (j > i);
    c[i] = c[j];
    const bit = i + TAU - N;
    c[j] = (s[bit >> 3] >> (bit & 7)) & 1 ? Q - 1 : 1;
  }
  return c;
}

// ML-DSA-87 keys from the 32-byte ξ (the same ones OpenSSL gives from a seed).
function mldsaKeygen(xi) {
  const hh = shake256(concat(xi, Uint8Array.of(K, L)), 128);
  const rho = hh.subarray(0, 32), rhop = hh.subarray(32, 96), Kk = hh.slice(96, 128);
  const A = [];
  for (let r = 0; r < K; r++) { A.push([]); for (let s = 0; s < L; s++) A[r].push(rejNTT(concat(rho, Uint8Array.of(s, r)))); }
  const s1 = [], s2 = [];
  for (let r = 0; r < L; r++) s1.push(rejBounded(concat(rhop, le2(r))));
  for (let r = 0; r < K; r++) s2.push(rejBounded(concat(rhop, le2(r + L))));
  const s1h = s1.map(ntt), s2h = s2.map(ntt);
  const t1 = [], t0 = [];
  for (let r = 0; r < K; r++) {
    let acc = new Array(N).fill(0);
    for (let s = 0; s < L; s++) acc = padd(acc, pmul(A[r][s], s1h[s]));
    const t = padd(invntt(acc), s2[r]);
    t1.push(t.map((x) => { let r0 = x % 8192; if (r0 > 4096) r0 -= 8192; return (x - r0) / 8192; }));
    t0.push(t.map((x) => { let r0 = x % 8192; if (r0 > 4096) r0 -= 8192; return modq(r0); }));
  }
  const pk = concat(rho, ...t1.map((p) => packBits(p, 10)));
  const tr = shake256(pk, 64);
  const sk = { A, s1h, s2h, t0h: t0.map(ntt), K: Kk, tr };
  // the FIPS 204 byte form of the secret key (skEncode), only when asked: the NIST test vectors compare it
  Object.defineProperty(sk, 'bytes', { get: () => concat(rho, Kk, tr, ...s1.map(etaPack), ...s2.map(etaPack), ...t0.map(t0Pack)) });
  return { pk, sk };
}

// skEncode / skDecode (FIPS 204, Algorithms 24–25): η = 2 → 3 bits a coefficient, t0 → 13 bits.
const etaPack = (p) => packBits(p.map((x) => 2 - centered(x)), 3);
const t0Pack = (p) => packBits(p.map((x) => 4096 - centered(x)), 13);
function mldsaSkDecode(b) {
  if (!(b instanceof Uint8Array) || b.length !== 128 + (L + K) * 96 + K * 416) throw new Error('an ML-DSA-87 secret key is 4896 bytes');
  const rho = b.subarray(0, 32), Kk = b.slice(32, 64), tr = b.slice(64, 128);
  const poly = (o, bits, f) => unpackBits(b.subarray(o, o + 32 * bits), bits, N).map((v) => modq(f - v));
  const s1 = [], s2 = [], t0 = [];
  let o = 128;
  for (let r = 0; r < L; r++, o += 96) s1.push(poly(o, 3, 2));
  for (let r = 0; r < K; r++, o += 96) s2.push(poly(o, 3, 2));
  for (let r = 0; r < K; r++, o += 416) t0.push(poly(o, 13, 4096));
  const A = [];
  for (let r = 0; r < K; r++) { A.push([]); for (let s = 0; s < L; s++) A[r].push(rejNTT(concat(rho, Uint8Array.of(s, r)))); }
  return { A, s1h: s1.map(ntt), s2h: s2.map(ntt), t0h: t0.map(ntt), K: Kk, tr };
}

// M' of the pure (external) interface: 0 ‖ |ctx| ‖ ctx ‖ M. xchain always signs with an empty context.
const NO_CTX = new Uint8Array(0);
const mprime = (msg, ctx) => {
  if (ctx.length > 255) throw new Error('an ML-DSA context is at most 255 bytes');
  return concat(Uint8Array.of(0, ctx.length), ctx, msg);
};

// ML-DSA-87 signature (pure, empty context by default — like crypto.sign(null, m, key) in Node).
function mldsaSign(sk, msg, rnd = randomBytes(32), ctx = NO_CTX) {
  return mldsaSignMu(sk, shake256(concat(sk.tr, mprime(msg, ctx)), 64), rnd);
}

// ML-Sign_internal from μ (FIPS 204, Algorithm 7). rnd = 32 zero bytes → the deterministic variant.
function mldsaSignMu(sk, mu, rnd) {
  const rhopp = shake256(concat(sk.K, rnd, mu), 64);
  for (let kappa = 0; ; kappa += L) {
    const y = [];
    for (let r = 0; r < L; r++) y.push(unpackBits(shake256(concat(rhopp, le2(kappa + r)), 640), 20, N).map((v) => modq(G1 - v)));
    const yh = y.map(ntt);
    const w = [];
    for (let r = 0; r < K; r++) { let acc = new Array(N).fill(0); for (let s = 0; s < L; s++) acc = padd(acc, pmul(sk.A[r][s], yh[s])); w.push(invntt(acc)); }
    const w1 = w.map((p) => p.map((x) => decompose(x)[0]));
    const ct = shake256(concat(mu, ...w1.map((p) => packBits(p, 4))), 64);
    const ch = ntt(sampleInBall(ct));
    const z = y.map((p, s) => padd(p, invntt(pmul(ch, sk.s1h[s]))));
    if (z.some((p) => inf(p) >= G1 - BETA)) continue;
    const wcs2 = w.map((p, r) => psub(p, invntt(pmul(ch, sk.s2h[r]))));
    if (wcs2.some((p) => p.some((x) => Math.abs(decompose(x)[1]) >= G2 - BETA))) continue;
    const ct0 = sk.t0h.map((p) => invntt(pmul(ch, p)));
    if (ct0.some((p) => inf(p) >= G2)) continue;
    // hint: do the high bits change if ct0 is added
    const hint = wcs2.map((p, r) => p.map((x, j) => decompose(x)[0] !== decompose((x + ct0[r][j]) % Q)[0]));
    if (hint.flat().filter(Boolean).length > OMEGA) continue;
    const hb = new Uint8Array(OMEGA + K);
    let idx = 0;
    hint.forEach((p, r) => { p.forEach((on, j) => { if (on) hb[idx++] = j; }); hb[OMEGA + r] = idx; });
    return concat(ct, ...z.map((p) => packBits(p.map((x) => G1 - centered(x)), 20)), hb);
  }
}

// ML-DSA-87 verification (FIPS 204, Algorithm 8; pure mode, empty context by default — like crypto.verify in Node ≥ 24).
// pk: 2592 bytes, sig: 4627 bytes. Needed where Node does not have ML-DSA yet (a site server).
function mldsaVerify(pk, msg, sig, ctx = NO_CTX) {
  if (!(pk instanceof Uint8Array) || pk.length !== 32 + K * 320) return false;
  let mp;
  try { mp = mprime(msg, ctx); } catch { return false; }
  return mldsaVerifyMu(pk, shake256(concat(shake256(pk, 64), mp), 64), sig);
}

// ML-Verify_internal from μ.
function mldsaVerifyMu(pk, mu, sig) {
  if (!(pk instanceof Uint8Array) || pk.length !== 32 + K * 320 || !(sig instanceof Uint8Array) || sig.length !== 64 + L * 640 + OMEGA + K) return false;
  const rho = pk.subarray(0, 32);
  const t1 = []; for (let r = 0; r < K; r++) t1.push(unpackBits(pk.subarray(32 + r * 320, 32 + (r + 1) * 320), 10, N));
  const ct = sig.subarray(0, 64);
  const z = []; for (let s = 0; s < L; s++) z.push(unpackBits(sig.subarray(64 + s * 640, 64 + (s + 1) * 640), 20, N).map((v) => modq(G1 - v)));
  // hints: indexes in every row strictly increase, the remaining bytes are zero
  const hb = sig.subarray(64 + L * 640);
  const hint = []; let idx = 0;
  for (let r = 0; r < K; r++) {
    const end = hb[OMEGA + r];
    if (end < idx || end > OMEGA) return false;
    const row = new Array(N).fill(false);
    for (let i = idx; i < end; i++) { if (i > idx && hb[i] <= hb[i - 1]) return false; row[hb[i]] = true; }
    hint.push(row); idx = end;
  }
  for (let i = idx; i < OMEGA; i++) if (hb[i] !== 0) return false;
  if (z.some((p) => inf(p) >= G1 - BETA)) return false;
  const ch = ntt(sampleInBall(ct));
  const zh = z.map(ntt);
  const w1 = [];
  for (let r = 0; r < K; r++) {
    let acc = new Array(N).fill(0);
    for (let s = 0; s < L; s++) acc = padd(acc, pmul(rejNTT(concat(rho, Uint8Array.of(s, r))), zh[s]));
    const w = invntt(psub(acc, pmul(ch, ntt(t1[r].map((x) => mulq(x, 1 << D))))));
    // UseHint: high bits shifted by the hint (m = 16)
    w1.push(w.map((x, j) => { const [r1, r0] = decompose(x); return hint[r][j] ? (r0 > 0 ? (r1 + 1) % 16 : (r1 + 15) % 16) : r1; }));
  }
  const ct2 = shake256(concat(mu, ...w1.map((p) => packBits(p, 4))), 64);
  let diff = 0; for (let i = 0; i < 64; i++) diff |= ct2[i] ^ ct[i];
  return diff === 0;
}

// ═════════════ Ed25519 (WebCrypto) and the hybrid key ═════════════

const ED_PKCS8 = fromHex('302e020100300506032b657004220420');
const b64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));

const addressOf = (pubHex) => 'x' + hash('xchain/address/v2/' + pubHex).slice(0, 48);
const isAddress = (a) => typeof a === 'string' && /^x[0-9a-f]{48}$/.test(a);

// The same key as Keypair in src/crypto.mjs: SHA-512('xchain/key/v2' ‖ secret ‖ index) → 32 bytes Ed25519 + 32 bytes ML-DSA.
class Keypair {
  static async fromEntropy(entropy, index = 0) {
    if (entropy.length !== 32) throw new Error('the secret must be 32 bytes');
    const seed = sha512(concat(utf8('xchain/key/v2'), entropy, utf8(String(index))));
    const kp = new Keypair();
    kp.entropy = Uint8Array.from(entropy);
    kp.ed = await subtle.importKey('pkcs8', concat(ED_PKCS8, seed.subarray(0, 32)), { name: 'Ed25519' }, true, ['sign']);
    const edPub = b64u((await subtle.exportKey('jwk', kp.ed)).x);
    const ml = mldsaKeygen(seed.slice(32, 64));
    kp.ml = ml.sk;
    kp.pub = toHex(edPub) + toHex(ml.pk);
    kp.address = addressOf(kp.pub);
    return kp;
  }
  async sign(zHex) {
    const m = fromHex(zHex);
    const e = new Uint8Array(await subtle.sign({ name: 'Ed25519' }, this.ed, m));
    return toHex(e) + toHex(mldsaSign(this.ml, m));
  }
}

// Hybrid signature check (Ed25519 + ML-DSA-87), like verifySig in src/crypto.mjs.
async function verifySig(pubHex, zHex, uHex) {
  try {
    if (!/^[0-9a-f]+$/.test(pubHex + zHex + uHex) || pubHex.length !== 2 * (32 + 2592) || uHex.length !== 2 * (64 + 4627)) return false;
    const m = fromHex(zHex);
    const ed = await subtle.importKey('raw', fromHex(pubHex.slice(0, 64)), { name: 'Ed25519' }, false, ['verify']);
    if (!(await subtle.verify({ name: 'Ed25519' }, ed, fromHex(uHex.slice(0, 128)), m))) return false;
    return mldsaVerify(fromHex(pubHex.slice(64)), m, fromHex(uHex.slice(128)));
  } catch { return false; }
}

// Payment reference (the memo field in X version 2), like memoProblem in src/x.mjs.
const MEMO_BAD = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/;
const memoProblem = (m) => (typeof m !== 'string' || !m.trim() || [...m].length > 140 || MEMO_BAD.test(m) ? 'a memo is 1 to 140 characters, no invisible ones' : null);

// ═════════════ 24 words (the same list as in src/words.mjs) ═════════════

let WORDS = null, INDEX = null;
const WORDLIST_FINGERPRINT = 'ecbb8c85';
function wordlist() {
  if (WORDS) return WORDS;
  const CONS = 'bdfgklmnprstvz', VOW = 'aeiou';
  const all = [];
  for (const a of CONS) for (const b of VOW) for (const c of CONS) for (const d of VOW) for (const e of CONS) all.push(a + b + c + d + e);
  const key = new Map(all.map((w) => [w, hash('xchain/words/order|' + w)]));
  all.sort((x, y) => (key.get(x) < key.get(y) ? -1 : 1));
  const masks = new Set(), out = [];
  for (const w of all) {
    const ms = [...w].map((_, i) => w.slice(0, i) + '?' + w.slice(i + 1));
    if (ms.some((m) => masks.has(m))) continue;
    ms.forEach((m) => masks.add(m));
    out.push(w);
    if (out.length === 2048) break;
  }
  out.sort();
  if (hash(out.join(' ')).slice(0, 8) !== WORDLIST_FINGERPRINT) throw new Error('the word list does not match the network');
  WORDS = out; INDEX = new Map(out.map((w, i) => [w, i]));
  return WORDS;
}

// domain: 'xchain/words/v1|' — the full code; 'xchain/share/v1|N|' — part N
const sumByte = (bytes, domain) => sha384(concat(utf8(domain), bytes))[0];

function toWords(bytes, domain = 'xchain/words/v1|') {
  wordlist();
  let bits = '';
  for (const b of bytes) bits += b.toString(2).padStart(8, '0');
  bits += sumByte(bytes, domain).toString(2).padStart(8, '0');
  return Array.from({ length: 24 }, (_, k) => WORDS[parseInt(bits.slice(k * 11, k * 11 + 11), 2)]);
}

function nearWords(w) {
  wordlist();
  const out = [];
  for (let i = 0; i < 5; i++) for (const ch of 'bdfgklmnprstvzaeiou') { const v = w.slice(0, i) + ch + w.slice(i + 1); if (v !== w && INDEX.has(v)) out.push(v); }
  return out;
}

function rawDecode(words) {
  let bits = '';
  for (const w of words) bits += INDEX.get(w).toString(2).padStart(11, '0');
  const bytes = new Uint8Array(32);
  for (let k = 0; k < 32; k++) bytes[k] = parseInt(bits.slice(k * 8, k * 8 + 8), 2);
  return { bytes, sum: parseInt(bits.slice(256, 264), 2) };
}

const splitWords = (text) => String(text ?? '').toLowerCase().trim().split(/[^a-z]+/).filter(Boolean);

// Words → bytes. Fixes one typo by itself. Returns { bytes, fixed }.
function fromWords(text, domain = 'xchain/words/v1|') {
  wordlist();
  const words = splitWords(text);
  if (words.length !== 24) throw new Error(`24 words are needed, but there are ${words.length}`);
  const unknown = words.map((w, i) => (INDEX.has(w) ? -1 : i)).filter((i) => i >= 0);
  if (unknown.length > 1) throw new Error(`unknown words: ${unknown.map((i) => `#${i + 1} «${words[i]}»`).join(', ')}`);
  const ok = (ws) => { const r = rawDecode(ws); return r.sum === sumByte(r.bytes, domain) ? r.bytes : null; };
  if (unknown.length === 1) {
    const i = unknown[0];
    const fits = nearWords(words[i]).filter((v) => ok(words.map((w, k) => (k === i ? v : w))));
    if (fits.length === 1) return { bytes: ok(words.map((w, k) => (k === i ? fits[0] : w))), fixed: [{ at: i + 1, was: words[i], now: fits[0] }] };
    throw new Error(`word #${i + 1} «${words[i]}» is not from the list${fits.length ? ` — maybe ${fits.join(' or ')}?` : ''}`);
  }
  const b = ok(words);
  if (!b) throw new Error('the words do not match the checksum — check the order and spelling');
  return { bytes: b, fixed: [] };
}

// ═════════════ «2 of 3» parts (Shamir's scheme over GF(256)) ═════════════
// Each part is also 24 words. Any two restore the code; a single one says NOTHING about it.

const GEXP = new Uint8Array(512), GLOG = new Uint8Array(256);
{ let x = 1; for (let i = 0; i < 255; i++) { GEXP[i] = x; GLOG[x] = i; x ^= (x << 1) ^ (x & 0x80 ? 0x11b : 0); x &= 255; } for (let i = 255; i < 512; i++) GEXP[i] = GEXP[i - 255]; }
const gmul = (a, b) => (a && b ? GEXP[GLOG[a] + GLOG[b]] : 0);
const gdiv = (a, b) => (a ? GEXP[(GLOG[a] + 255 - GLOG[b]) % 255] : 0);
const shareDomain = (n) => `xchain/share/v1|${n}|`;

// Which part numbers a part's words pass the checksum for. The checksum is one byte, so words made for one
// number also pass for another one time in 256: parts made before this check could be read two ways.
function partFits(text) {
  const r = [];
  for (const n of [1, 2, 3]) { try { r.push({ n, ...fromWords(text, shareDomain(n)) }); } catch { /* not this number */ } }
  return r;
}

function splitSecret(entropy) {
  // made so that every part fits ONLY its own number: restoring never has to guess
  for (;;) {
    const a = randomBytes(32);
    const parts = [1, 2, 3].map((x) => ({ n: x, words: toWords(entropy.map((s, i) => s ^ gmul(a[i], x)), shareDomain(x)) }));
    if (parts.every((p) => { const f = partFits(p.words.join(' ')); return f.length === 1 && f[0].n === p.n; })) return parts;
  }
}

// the code from two points of the line; with a third point, null unless it lies on the same line
function joinPoints(pts) {
  const [{ n: x1, bytes: y1 }, { n: x2, bytes: y2 }] = pts;
  const s = y1.map((_, i) => gdiv(gmul(y1[i], x2) ^ gmul(y2[i], x1), x1 ^ x2));
  for (const { n: x3, bytes: y3 } of pts.slice(2)) {
    for (let i = 0; i < s.length; i++) if ((s[i] ^ gmul(gdiv(y1[i] ^ s[i], x1), x3)) !== y3[i]) return null;
  }
  return s;
}

// parts: two (or three) texts of 24 words; the part number is detected by itself.
// If old parts can be read more than one way, two parts are not enough to tell: the error says so
// (err.candidates has every possible code) and the third part settles it.
function combineParts(texts) {
  const fits = texts.map(partFits);
  if (fits.some((f) => !f.length)) throw new Error('this is not a part of an xchain code (or the words have a mistake)');
  const out = new Map();
  const pick = (i, used, chosen) => {
    if (i === fits.length) { const s = joinPoints(chosen); if (s) out.set(toHex(s), s); return; }
    for (const f of fits[i]) if (!used.has(f.n)) pick(i + 1, new Set([...used, f.n]), [...chosen, f]);
  };
  pick(0, new Set(), []);
  if (!out.size) throw new Error(texts.length > 2 ? 'these three parts are not from the same code' : 'two DIFFERENT parts are needed');
  if (out.size > 1) { const e = new Error('these two parts can be read more than one way: add the third part'); e.candidates = [...out.values()]; throw e; }
  return [...out.values()][0];
}

// ═════════════ key file and storage on the device (PBKDF2 + AES-GCM) ═════════════

const ITER = 600_000;
async function aesKey(password, salt) {
  const base = await subtle.importKey('raw', utf8(password), 'PBKDF2', false, ['deriveKey']);
  return subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ITER }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function lockSecret(entropy, password, address) {
  const salt = randomBytes(16), iv = randomBytes(12);
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: utf8(address) }, await aesKey(password, salt), entropy);
  return { v: 1, kind: 'xchain-key', address, kdf: { alg: 'PBKDF2-SHA256', iter: ITER, salt: toHex(salt) }, iv: toHex(iv), ct: toHex(new Uint8Array(ct)) };
}
async function unlockSecret(box, password) {
  if (box?.kind !== 'xchain-key' || box.v !== 1) throw new Error('this is not an xchain key file');
  try {
    const pt = await subtle.decrypt({ name: 'AES-GCM', iv: fromHex(box.iv), additionalData: utf8(box.address) }, await aesKey(password, fromHex(box.kdf.salt)), fromHex(box.ct));
    return new Uint8Array(pt);
  } catch { throw new Error('wrong password (or the file is damaged)'); }
}

// Hardware key (WebAuthn PRF): 32 bytes of secret from the key → HKDF-SHA256 → AES-GCM. The secret never leaves the YubiKey/passkey.
async function rawKey(secret, salt) {
  const base = await subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: utf8('xpex/hwkey/v1') }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function lockSecretRaw(entropy, secret, address) {
  if (!secret || secret.length < 32) throw new Error('the key secret is too small');
  const salt = randomBytes(16), iv = randomBytes(12);
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: utf8(address) }, await rawKey(secret, salt), entropy);
  return { v: 1, kind: 'xchain-key-hw', address, salt: toHex(salt), iv: toHex(iv), ct: toHex(new Uint8Array(ct)) };
}
async function unlockSecretRaw(box, secret) {
  if (box?.kind !== 'xchain-key-hw' || box.v !== 1) throw new Error('this is not a hardware key record');
  try {
    const pt = await subtle.decrypt({ name: 'AES-GCM', iv: fromHex(box.iv), additionalData: utf8(box.address) }, await rawKey(secret, fromHex(box.salt)), fromHex(box.ct));
    return new Uint8Array(pt);
  } catch { throw new Error('this key does not fit this account'); }
}

// ═════════════ canonical JSON, work, X ═════════════

function canon(v) {
  if (Array.isArray(v)) return '[' + v.map(canon).join(',') + ']';
  if (v && typeof v === 'object') return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canon(v[k])).join(',') + '}';
  return JSON.stringify(v);
}
function zeroBits(h) {
  let n = 0;
  for (const ch of h) { const v = parseInt(ch, 16); if (v === 0) { n += 4; continue; } return n + Math.clz32(v) - 28; }
  return n;
}
// Work in chunks so the page does not «freeze»; onProgress(tries)
async function doWork(z, bits, onProgress = () => {}) {
  for (let i = 0; ; i++) {
    if (zeroBits(hash(z + ':' + i)) >= bits) return i;
    if (i % 2000 === 1999) { onProgress(i + 1); await new Promise((r) => setTimeout(r, 0)); }
  }
}

// token ranges (like src/ranges.mjs)
function normalize(list) {
  const out = [];
  for (const r of list.map(([a, b]) => [a, b]).sort((x, y) => x[0] - y[0])) { const l = out[out.length - 1]; if (l && r[0] <= l[1] + 1) l[1] = Math.max(l[1], r[1]); else out.push(r); }
  return out;
}
const count = (list) => list.reduce((n, [a, b]) => n + (b - a + 1), 0);
const freeOf = (acc) => acc.unspent.filter((u) => u.final && !u.lock && !u.maturing);
function pickUnits(unspent, n) {
  const out = [];
  let parents = 0;
  for (const u of [...unspent].sort((a, b) => count(b.ranges) - count(a.ranges))) {
    if (n <= 0) break;
    if (++parents > 16) throw new Error('the amount is spread over too many pieces');
    for (const [a, b] of u.ranges) { if (n <= 0) break; const take = Math.min(n, b - a + 1); out.push([a, a + take - 1]); n -= take; }
  }
  return n > 0 ? null : normalize(out);
}
function intersect(A, B) { const o = []; for (const [a, b] of A) for (const [c, d] of B) { const lo = Math.max(a, c), hi = Math.min(b, d); if (lo <= hi) o.push([lo, hi]); } return normalize(o); }
function subtract(A, B) {
  const out = [];
  for (const r of A) { let p = [r]; for (const [c, d] of B) { const nx = []; for (const [x, y] of p) { if (d < x || c > y) { nx.push([x, y]); continue; } if (x < c) nx.push([x, c - 1]); if (d < y) nx.push([d + 1, y]); } p = nx; } out.push(...p); }
  return normalize(out);
}

// X — like buildX + createX in Node. opts: { hold, nick, onProgress }
// lock = validator key (stake, to — your own address); memo = payment reference (then X version 2)
// source — which tokens to take: 'free' (default), 'locked' (staked: for unstaking), 'any' (free or staked: for restaking)
async function buildX(kp, { net, work, head, unspent }, to, wanted, { hold = 0, nick = null, lock = null, memo = null, source = 'free', onProgress } = {}) {
  let rest = normalize(wanted);
  const moves = [];
  const pool = unspent.filter((u) => (source === 'any' ? true : source === 'locked' ? Boolean(u.lock) : !u.lock && !u.maturing));
  for (const u of pool) {
    const take = intersect(u.ranges, rest);
    if (!take.length) continue;
    moves.push({ parent: u.parent, ranges: take });
    rest = subtract(rest, take);
  }
  if (rest.length) throw new Error('not enough free tokens');
  moves.sort((a, b) => (a.parent < b.parent ? -1 : 1));
  const base = { net, from: kp.pub, seq: head.seq + 1, prev: head.id, to, moves, time: Date.now(), hold, lock, nick };
  const body = memo == null ? { v: 1, ...base } : { v: 2, ...base, memo };
  const z = hash(canon(body));
  const u = await kp.sign(z);
  const i = await doWork(z, work, onProgress);
  return { ...body, co: null, z, u, i };
}

// Undo of an unsealed transfer that was sent with a hold (like makeUndo in src/undo.mjs)
async function buildUndo(kp, { net, work, target }, { onProgress } = {}) {
  const body = { v: 1, kind: 'undo', net, from: kp.pub, target, time: Date.now() };
  const z = hash(canon(body));
  return { ...body, z, u: await kp.sign(z), i: await doWork(z, work, onProgress) };
}

// Rank / service action (like makeRankOp in src/ranks.mjs)
async function buildRankOp(kp, { net, work, op, a = {} }, { onProgress } = {}) {
  const body = { v: 1, kind: 'rank', net, from: kp.pub, op, a, time: Date.now() };
  const z = hash(canon(body));
  const u = await kp.sign(z);
  const i = await doWork(z, work, onProgress);
  return { ...body, z, u, i };
}

// Escrow deal, service token, fair randomness — the same form as a rank action (kind: escrow | token | rand)
async function buildKindOp(kp, { net, work, kind, op, a = {} }, { onProgress } = {}) {
  const body = { v: 1, kind, net, from: kp.pub, op, a, time: Date.now() };
  const z = hash(canon(body));
  const u = await kp.sign(z);
  const i = await doWork(z, work, onProgress);
  return { ...body, z, u, i };
}

// Profile (like makeProfile in src/profile.mjs); msg — the messenger keys { x, k, relay }, or null to remove, or undefined.
async function buildProfile(kp, { net, work, n, name = '', bio = '', commission = null, msg = undefined }, { onProgress } = {}) {
  const body = { v: 1, kind: 'profile', net, from: kp.pub, n, name, bio, commission, ...(msg !== undefined ? { msg } : {}), time: Date.now() };
  const z = hash(canon(body));
  const u = await kp.sign(z);
  const i = await doWork(z, work, onProgress);
  return { ...body, z, u, i };
}

// Proposal and vote (like makeProposal / makeBallot in src/gov.mjs)
async function buildGovOp(kp, { net, work, kind, title, changes = {}, version = null, proposal, choice }, { onProgress } = {}) {
  const body = kind === 'proposal'
    ? { v: 1, kind: 'proposal', net, from: kp.pub, title, changes, version, time: Date.now() }
    : { v: 1, kind: 'ballot', net, from: kp.pub, proposal, choice, time: Date.now() };
  const z = hash(canon(body));
  const u = await kp.sign(z);
  const i = await doWork(z, work, onProgress);
  return { ...body, z, u, i };
}

// Guardians (like src/guard.mjs): protection settings, a guardian's second signature, recovery request and its cancel
const cosignDigest = (kind, z) => hash(`xchain/cosign|${kind}|${z}`);
async function cosign(kp, kind, z) { return { by: kp.pub, u: await kp.sign(cosignDigest(kind, z)) }; }
async function buildGuard(kp, { net, work, n, guardians = [], threshold = 0, limit = null }, { onProgress } = {}) {
  const body = { v: 1, kind: 'guard', net, from: kp.pub, n, guardians: [...guardians].sort(), threshold, limit, time: Date.now() };
  const z = hash(canon(body));
  return { ...body, co: null, z, u: await kp.sign(z), i: await doWork(z, work, onProgress) };
}
async function buildRecover({ net, work, account, to }, { onProgress } = {}) {
  const body = { v: 1, kind: 'recover', net, account, to, time: Date.now() };
  const z = hash(canon(body));
  return { ...body, sigs: [], z, i: await doWork(z, work, onProgress) };
}
// The request comes from another guardian: z must be the hash of what it says, or one would sign something else than shown.
async function addRecoverSig(r, kp) {
  if (hash(canon({ v: r.v, kind: r.kind, net: r.net, account: r.account, to: r.to, time: r.time })) !== r.z) throw new Error('the request does not match its z');
  if (r.sigs.some((s) => s.by === kp.pub)) return r;
  return { ...r, sigs: [...r.sigs, await cosign(kp, 'recover', r.z)].sort((a, b) => (a.by < b.by ? -1 : 1)) };
}
async function buildRCancel(kp, { net, work, target }, { onProgress } = {}) {
  const body = { v: 1, kind: 'rcancel', net, from: kp.pub, target, time: Date.now() };
  const z = hash(canon(body));
  return { ...body, z, u: await kp.sign(z), i: await doWork(z, work, onProgress) };
}

const NICK_RE = /^[a-z0-9_]{1,32}$/;
// Reserved nicks come from the node as hashes «h:…» (src/nick.mjs nickHash); older nodes send plain nicks — both work.
const nickHash = (nick) => 'h:' + hash('xchain/nick/v1|' + nick).slice(0, 32);
const isReserved = (nick, list = []) => list.includes(nick) || list.includes(nickHash(nick));
const nickExtra = (name, w = { short: 8, mid: 4, long: 0 }) => (name.length <= 2 ? w.short : name.length <= 5 ? w.mid : w.long);

return { utf8, toHex, fromHex, concat, randomBytes, sha512, sha384, hash, Shake, shake256, shake128, mldsaKeygen, mldsaSkDecode, mldsaSign, mldsaSignMu, mldsaVerify, mldsaVerifyMu, addressOf, isAddress, Keypair, verifySig, memoProblem, WORDLIST_FINGERPRINT, wordlist, toWords, nearWords, splitWords, fromWords, splitSecret, combineParts, lockSecret, unlockSecret, lockSecretRaw, unlockSecretRaw, canon, zeroBits, doWork, normalize, count, freeOf, pickUnits, buildX, buildUndo, buildRankOp, buildKindOp, buildProfile, buildGovOp, cosignDigest, cosign, buildGuard, buildRecover, addRecoverSig, buildRCancel, NICK_RE, nickHash, isReserved, nickExtra };
})();

const __msg = (() => {
// xchain SDK · messenger: end-to-end, post-quantum, sealed sender. A chain tool — any site or app can use it.
//
// What is where
//   chain   — only PUBLIC keys: the profile field msg { x, k, relay } (X25519 + ML-KEM-1024, the relay's service id).
//             Only accounts with a nick may publish them. A relay is run by a service of type III and up (rank op relay).
//   relay   — keeps sealed boxes in mailboxes (sdk/relay.mjs). It sees: a mailbox id, a box of padded size, a time.
//             It does NOT see who sent it, what is inside, or the size of the text.
//   devices — the secret keys: derived from the account's 24 words, never sent anywhere.
//
// A message
//   inner  = { v, kind: 'xchain/msg', from: account public key, to: address, t, id, text, reply }
//   signed with the account key (Ed25519 + ML-DSA-87) — the recipient knows it is really that @nick;
//   sealed: a fresh X25519 key + a fresh ML-KEM-1024 encapsulation to the recipient's keys → HKDF-SHA-256 →
//   AES-256-GCM over { inner, sig }, padded to 1, 4, 16 or 64 KB. Breaking it needs breaking BOTH X25519 and ML-KEM.
//   Mailbox = hash of the recipient's X25519 key, so the relay can file it without learning the sender.
//
// Honest limits (v1): no forward secrecy beyond rotating keys (publish a new msg in the profile); the relay knows
// which mailbox gets mail and when; the hosting provider of a relay may see IP addresses.

const C = __xcrypto;
const { mlkemKeygen, mlkemEncaps, mlkemDecaps, MLKEM_EK, MLKEM_CT } = __mlkem;

const subtle = globalThis.crypto.subtle;
const X_PKCS8 = C.fromHex('302e020100300506032b656e04220420');
const BUCKETS = [1024, 4096, 16384, 65536];
const MAX_TEXT = 60_000;
const b64 = (u8) => (typeof Buffer !== 'undefined' ? Buffer.from(u8).toString('base64') : btoa(String.fromCharCode(...u8)));
const unb64 = (s) => (typeof Buffer !== 'undefined' ? new Uint8Array(Buffer.from(s, 'base64')) : Uint8Array.from(atob(s), (c) => c.charCodeAt(0)));

const mailboxOf = (xHex) => C.hash('xchain/mailbox/v1|' + xHex).slice(0, 32);

// The messenger keys of an account, from its secret (the same 24 words give the same keys on every device).
async function msgKeysFrom(entropy) {
  const xs = C.sha512(C.concat(C.utf8('xchain/msg/x25519/v1|'), entropy)).subarray(0, 32);
  const ks = C.sha512(C.concat(C.utf8('xchain/msg/mlkem/v1|'), entropy));
  const xPriv = await subtle.importKey('pkcs8', C.concat(X_PKCS8, xs), { name: 'X25519' }, true, ['deriveBits']);
  const x = C.toHex(C.fromHex(b64uToHex((await subtle.exportKey('jwk', xPriv)).x)));
  const { ek, dk } = mlkemKeygen(ks);
  return { x, k: C.toHex(ek), xPriv, dk, mailbox: mailboxOf(x) };
}
function b64uToHex(s) { const b = s.replace(/-/g, '+').replace(/_/g, '/'); return C.toHex(unb64(b + '='.repeat((4 - (b.length % 4)) % 4))); }

async function hkdfKey(ikm, salt) {
  const base = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: C.utf8('xchain/msg/v1') }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

function pad(bytes) {
  const need = bytes.length + 4;
  const size = BUCKETS.find((b) => b >= need);
  if (!size) throw new Error('the message is too long');
  const out = C.randomBytes(size); // random filler, not zeros
  new DataView(out.buffer).setUint32(0, bytes.length);
  out.set(bytes, 4);
  return out;
}
function unpad(bytes) {
  const n = new DataView(bytes.buffer, bytes.byteOffset).getUint32(0);
  if (n > bytes.length - 4) throw new Error('bad padding');
  return bytes.subarray(4, 4 + n);
}

// Seal a signed message for a recipient's public keys { x, k }.
async function seal(recipient, payload) {
  if (!/^[0-9a-f]{64}$/.test(recipient.x) || recipient.k.length !== MLKEM_EK * 2) throw new Error('bad recipient keys');
  const eph = await subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  const ephPub = new Uint8Array(await subtle.exportKey('raw', eph.publicKey));
  const theirX = await subtle.importKey('raw', C.fromHex(recipient.x), { name: 'X25519' }, false, []);
  const s1 = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: theirX }, eph.privateKey, 256));
  const { key: s2, ct } = mlkemEncaps(C.fromHex(recipient.k));
  const salt = C.sha512(C.concat(ephPub, ct, C.fromHex(recipient.x)));
  const aes = await hkdfKey(C.concat(s1, s2), salt);
  const iv = C.randomBytes(12);
  const data = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv }, aes, pad(C.utf8(JSON.stringify(payload)))));
  return { v: 1, e: C.toHex(ephPub), c: b64(ct), n: b64(iv), d: b64(data) };
}

// Open a box with our keys. Throws if it is not for us or was changed.
async function open(keys, box) {
  if (!box || box.v !== 1 || !/^[0-9a-f]{64}$/.test(box.e)) throw new Error('not a message box');
  const ephPub = C.fromHex(box.e), ct = unb64(box.c), iv = unb64(box.n), data = unb64(box.d);
  if (ct.length !== MLKEM_CT || iv.length !== 12) throw new Error('not a message box');
  const theirEph = await subtle.importKey('raw', ephPub, { name: 'X25519' }, false, []);
  const s1 = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: theirEph }, keys.xPriv, 256));
  const s2 = mlkemDecaps(keys.dk, ct);
  const salt = C.sha512(C.concat(ephPub, ct, C.fromHex(keys.x)));
  const aes = await hkdfKey(C.concat(s1, s2), salt);
  const plain = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv }, aes, data));
  return JSON.parse(new TextDecoder().decode(unpad(plain)));
}

// The signed inside of a message.
async function signMessage(kp, { to, text, reply = null, t = Date.now() }) {
  if (typeof text !== 'string' || !text.trim() || text.length > MAX_TEXT) throw new Error(`a message is 1–${MAX_TEXT} characters`);
  const inner = { v: 1, kind: 'xchain/msg', from: kp.pub, to, t, id: C.toHex(C.randomBytes(16)), text, reply };
  return { inner, sig: await kp.sign(C.hash(C.canon(inner))) };
}

// Check the signature inside an opened box: returns { from: address, ... } or throws.
async function verifyMessage(payload, myAddress) {
  const { inner, sig } = payload ?? {};
  if (!inner || inner.v !== 1 || inner.kind !== 'xchain/msg' || typeof inner.from !== 'string' || typeof sig !== 'string') throw new Error('not a message');
  if (inner.to !== myAddress) throw new Error('this message was meant for another address'); // a forwarded box
  if (!(await C.verifySig(inner.from, C.hash(C.canon(inner)), sig))) throw new Error('the signature is not valid');
  return { from: C.addressOf(inner.from), to: inner.to, t: inner.t, id: inner.id, text: inner.text, reply: inner.reply ?? null };
}

// ───────────── relay requests ─────────────

const putDigest = (mailbox, box) => C.hash('xchain/relay-put/v1|' + mailbox + '|' + C.hash(C.canon(box)));
const authDigest = (mailbox, t, what) => C.hash(`xchain/relay-auth/v1|${what}|${mailbox}|${t}`);

async function authFor(kp, mailbox, what, t = Date.now()) {
  return { mailbox, address: C.addressOf(kp.pub), pub: kp.pub, t, sig: await kp.sign(authDigest(mailbox, t, what)) };
}

// ───────────── a client any site or app can use ─────────────
// new MsgClient({ node: 'https://node.example' })  — or { req(path, body) } to reuse an existing node connection.
// kp — the account's keypair (SDK Keypair: has .pub, .entropy, .sign). Nothing secret leaves the device.
class MsgClient {
  constructor({ node = null, req = null } = {}) {
    this.req = req ?? (async (path, body) => {
      const r = await fetch(node + path, body ? { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) } : {});
      const j = await r.json().catch(() => ({}));
      return r.status === 404 && !body ? { __notFound: true, ...j } : j;
    });
    this.keyCache = new Map();
  }
  #err(code, message) { const e = new Error(message); e.code = code; throw e; }
  async #post(url, body) { return (await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })).json(); }
  async keysOf(who) { const r = await this.req(`/msgkeys/${encodeURIComponent(who)}`); return r.__notFound || r.error ? null : r; }
  async relays() { return (await this.req('/relays')).relays ?? []; }
  async nickOf(address) { const r = await this.req(`/rank/${address}`).catch(() => null); return r?.nick ?? null; }
  async myKeys(kp) {
    if (!this.keyCache.has(kp.pub)) this.keyCache.set(kp.pub, await msgKeysFrom(kp.entropy));
    return this.keyCache.get(kp.pub);
  }
  /** Publish (or rotate) the keys in the profile with the chosen relay (a service id). The account needs a nick. */
  async publish(kp, relay, { onProgress } = {}) {
    const keys = await this.myKeys(kp);
    const info = await this.req('/chain');
    const work = (await this.req('/work')).bits;
    const cur = (await this.req(`/profile/${C.addressOf(kp.pub)}`)).profile;
    const body = { v: 1, kind: 'profile', net: info.net, from: kp.pub, n: (cur?.n ?? 0) + 1, name: cur?.name ?? '', bio: cur?.bio ?? '', commission: cur?.commission ?? null, msg: { x: keys.x, k: keys.k, relay }, time: Date.now() };
    const z = C.hash(C.canon(body));
    const o = { ...body, z, u: await kp.sign(z), i: await C.doWork(z, work, onProgress) };
    const r = await this.req('/x', o);
    if (r.status !== 'ok' && r.status !== 'known') this.#err('REJECTED', r.error ?? 'The network rejected the profile');
    return { id: z };
  }
  /** Send to an @nick or address: sealed for their keys, put into their relay. */
  async send(kp, to, text, { reply = null, onProgress } = {}) {
    const them = await this.keysOf(to);
    if (!them) this.#err('NO_KEYS', `${to} has no messenger keys yet`);
    if (!them.relayUrl) this.#err('NO_RELAY', `${to} has no relay`);
    const box = await seal(them, await signMessage(kp, { to: them.address, text, reply }));
    const mailbox = mailboxOf(them.x);
    const info = await (await fetch(them.relayUrl + '/info')).json();
    const i = await C.doWork(putDigest(mailbox, box), info.workBits ?? 14, onProgress);
    const r = await this.#post(them.relayUrl + '/put', { mailbox, box, i });
    if (!r.ok) this.#err('NOT_DELIVERED', r.error ?? 'The relay did not take the message');
    return { id: r.id, to: them.address };
  }
  /** Read the mailbox: opened, signature-checked messages [{ box, at, from, nick, t, id, text, reply }]. */
  async inbox(kp, { since = 0 } = {}) {
    const keys = await this.myKeys(kp);
    const me = await this.keysOf(C.addressOf(kp.pub));
    if (!me?.relayUrl || me.x !== keys.x) this.#err('NO_KEYS', 'Publish your messenger keys first');
    const r = await this.#post(me.relayUrl + '/fetch', { auth: await authFor(kp, keys.mailbox, 'fetch'), since });
    if (r.error) this.#err('RELAY', r.error);
    const out = [];
    for (const it of r.items ?? []) {
      try {
        const m = await verifyMessage(await open(keys, it.box), C.addressOf(kp.pub));
        out.push({ ...m, box: it.id, at: it.at, nick: await this.nickOf(m.from) });
      } catch { out.push({ box: it.id, at: it.at, broken: true }); }
    }
    return out;
  }
  /** Delete read boxes from the relay. */
  async ack(kp, ids) {
    const keys = await this.myKeys(kp);
    const me = await this.keysOf(C.addressOf(kp.pub));
    return this.#post(me.relayUrl + '/ack', { auth: await authFor(kp, keys.mailbox, 'ack'), ids });
  }
}



return { MLKEM_EK, MAX_TEXT, mailboxOf, msgKeysFrom, seal, open, signMessage, verifyMessage, putDigest, authDigest, authFor, MsgClient };
})();

const __xchain = (() => {
// xchain SDK — the "skeleton" a website builds on. Browser + Node ≥ 24. Zero dependencies.
//
//   import { Account, XChain, formatXPC, parseXPC } from './xchain.mjs';
//
// Accounts live ONLY on the user's device: the secret never goes to the site or to a node.
// The site sees an address (x…), an optional @nick and signed objects — nothing else.
// Every error is an XChainError with a stable `code` (translate it on the site), see README.md.

const C = __xcrypto;
const M = __msg;

class XChainError extends Error {
  constructor(code, message, extra = {}) { super(message); this.name = 'XChainError'; this.code = code; Object.assign(this, extra); }
}
const fail = (code, message, extra) => { throw new XChainError(code, message, extra); };

// ───────────── amounts ─────────────
const UNIT = 1000; // 1 XPC = 1000 units
function formatXPC(units, { ticker = true } = {}) {
  const neg = units < 0, u = Math.abs(units);
  const frac = String(u % UNIT).padStart(3, '0').replace(/0+$/, '');
  return `${neg ? '-' : ''}${Math.floor(u / UNIT).toLocaleString('en-US')}${frac ? '.' + frac : ''}${ticker ? ' XPC' : ''}`;
}
function parseXPC(s) {
  const t = String(s ?? '').trim().replace(',', '.');
  if (!/^\d+(\.\d{1,3})?$/.test(t)) fail('INVALID_AMOUNT', 'Amount must be a number of XPC with up to 3 decimals');
  const [w, f = ''] = t.split('.');
  const units = Number(w) * UNIT + Number(f.padEnd(3, '0'));
  if (!Number.isSafeInteger(units) || units < 1) fail('INVALID_AMOUNT', 'Amount must be greater than 0');
  return units;
}

const isAddress = C.isAddress;
const NICK_RE = C.NICK_RE;
const normalizeNick = (s) => String(s ?? '').trim().replace(/^@/, '').toLowerCase();

// ───────────── account (on the device) ─────────────

const LOGIN_PREFIX = 'xchain/login/v1|';
const loginDigest = (m) => C.hash(LOGIN_PREFIX + C.canon({ kind: m.kind, v: m.v, domain: m.domain, nonce: m.nonce, address: m.address, issuedAt: m.issuedAt }));

class Account {
  #kp; #entropy; #parts = null;
  static async #from(entropy) {
    const a = new Account();
    a.#entropy = Uint8Array.from(entropy);
    a.#kp = await C.Keypair.fromEntropy(a.#entropy);
    return a;
  }

  /** New account with a fresh random secret. */
  static create() { return Account.#from(C.randomBytes(32)); }

  /** From 24 words. Fixes one typo itself → { account, fixed: [{ at, was, now }] }. */
  static async fromWords(text) {
    let r;
    try { r = C.fromWords(text); } catch (e) { fail('INVALID_WORDS', 'These are not valid xchain words (check order and spelling)', { detail: e.message }); }
    return { account: await Account.#from(r.bytes), fixed: r.fixed };
  }

  /** From any TWO of the three backup parts (each part is 24 words); all three also work. */
  static async fromParts(texts) {
    let e;
    try { e = C.combineParts(texts); } catch (err) {
      if (err.candidates) {
        // parts made by an older version can, rarely, be read two ways: show the addresses, the third part decides
        const addresses = await Promise.all(err.candidates.map(async (c) => (await Account.#from(c)).address));
        fail('AMBIGUOUS_PARTS', 'These two parts fit more than one account. Add the third part, or restore from the 24 words.', { addresses });
      }
      fail('INVALID_PARTS', texts.length > 2 ? 'These parts are not from the same account' : 'Need two different valid parts', { detail: err.message });
    }
    return Account.#from(e);
  }

  /** From an encrypted key file (.xkey — object or its JSON text) and its password. */
  static async fromKeyFile(file, password) {
    let box;
    try { box = typeof file === 'string' ? JSON.parse(file) : file; } catch { fail('NOT_A_KEY_FILE', 'This is not an xchain key file'); }
    if (box?.kind !== 'xchain-key') fail('NOT_A_KEY_FILE', 'This is not an xchain key file');
    let e;
    try { e = await C.unlockSecret(box, password); } catch { fail('BAD_PASSWORD', 'Wrong password (or damaged file)'); }
    return Account.#from(e);
  }

  /** Re-open an account with a hardware-key secret (WebAuthn PRF output, 32 bytes) — see lockWithKey(). */
  static async unlockWithKey(box, secret) {
    let e;
    try { e = await C.unlockSecretRaw(box, secret); } catch { fail('WRONG_KEY', 'This hardware key does not open this account'); }
    return Account.#from(e);
  }

  /** Re-open an account saved on this device with lock(). */
  static async unlock(stored, password) {
    if (stored?.kind !== 'xchain-key') fail('NOT_A_KEY_FILE', 'Nothing saved on this device');
    let e;
    try { e = await C.unlockSecret(stored, password); } catch { fail('BAD_PASSWORD', 'Wrong device password'); }
    return Account.#from(e);
  }

  get address() { return this.#kp.address; }
  get pub() { return this.#kp.pub; }

  // ── backups ──
  /** The 24 words (the master code). */
  words() { return C.toWords(this.#entropy); }
  /** Does the user's answer match? answers: { [index0..23]: 'word' } */
  checkWords(answers) { const w = this.words(); return Object.entries(answers).every(([i, v]) => String(v).trim().toLowerCase() === w[Number(i)]); }
  /** 3 parts, any two restore. Generated once per Account object (random each time otherwise). */
  parts() { return (this.#parts ??= C.splitSecret(this.#entropy)).map((p) => ({ n: p.n, words: [...p.words] })); }
  checkPart(n, answers) { const w = this.parts()[n - 1].words; return Object.entries(answers).every(([i, v]) => String(v).trim().toLowerCase() === w[Number(i)]); }
  /** Encrypted key file for a USB stick → { filename, text }. Password ≥ 10 chars. */
  async keyFile(password) {
    if (String(password).length < 10) fail('WEAK_PASSWORD', 'Key file password must be at least 10 characters');
    return { filename: `xchain-${this.address.slice(1, 9)}.xkey`, text: JSON.stringify(await C.lockSecret(this.#entropy, password, this.address), null, 1) };
  }
  /** Encrypted blob to keep on this device (e.g. localStorage). Password ≥ 8 chars. */
  async lock(password) {
    if (String(password).length < 8) fail('WEAK_PASSWORD', 'Device password must be at least 8 characters');
    return C.lockSecret(this.#entropy, password, this.address);
  }

  /** Encrypt the code with a hardware-key secret (WebAuthn PRF output). The secret never leaves the key. */
  async lockWithKey(secret) {
    if (!secret || secret.length < 32) fail('BAD_KEY_SECRET', 'Hardware key gave no secret');
    return C.lockSecretRaw(this.#entropy, secret, this.address);
  }

  // ── signing ──
  /** Sign-in proof for a site challenge { domain, nonce, issuedAt } (from sdk/server.mjs). */
  async signLogin(challenge) {
    const m = { kind: 'xchain/login', v: 1, domain: String(challenge.domain), nonce: String(challenge.nonce), address: this.address, issuedAt: Number(challenge.issuedAt) };
    return { ...m, pub: this.pub, u: await this.#kp.sign(loginDigest(m)) };
  }
  /** Internal: used by XChain to build transfers. */
  _keypair() { return this.#kp; }
}

// ───────────── chain (talks to nodes) ─────────────

class XChain {
  /** nodes: node HTTP URLs, tried in order. */
  constructor({ nodes = ['http://127.0.0.1:9101'], timeoutMs = 10_000 } = {}) {
    if (!nodes.length) fail('NO_NODES', 'Give at least one node URL');
    this.nodes = nodes;
    this.timeoutMs = timeoutMs;
    this._info = null;
  }

  async #req(path, body) {
    let last;
    for (const base of this.nodes) {
      try {
        const r = await fetch(base + path, {
          method: body ? 'POST' : 'GET', headers: body ? { 'content-type': 'application/json' } : undefined,
          body: body ? JSON.stringify(body) : undefined, signal: AbortSignal.timeout(this.timeoutMs),
        });
        const j = await r.json();
        if (r.status === 404) return { __notFound: true, ...j };
        if (r.status === 403) { last = new Error(j.error); continue; }
        if (!r.ok && !j.status) { last = new Error(j.error ?? 'HTTP ' + r.status); continue; }
        return j;
      } catch (e) { last = e; }
    }
    fail('NODE_UNAVAILABLE', 'No xchain node answered', { detail: last?.message });
  }

  /** Network facts: { net, ticker, unit, work, feeAddress, nickFee, nickWork, reserved, dev, height }. Cached. */
  async info(refresh = false) {
    if (!this._info || refresh) this._info = await this.#req('/chain');
    return this._info;
  }

  /** Balance & nick: { address, nick, balance, pending, raw } — amounts in units (formatXPC). */
  async account(address) {
    if (!isAddress(address)) fail('INVALID_ADDRESS', 'Address must look like x + 48 hex characters');
    const raw = await this.#req(`/account/${address}`);
    const free = C.freeOf(raw).reduce((s, u) => s + C.count(u.ranges), 0);
    const all = (raw.unspent ?? []).reduce((s, u) => s + C.count(u.ranges), 0);
    return { address, nick: raw.nick ?? null, balance: free, pending: all - free, raw };
  }

  /** Latest activity of an address or @nick (newest first). */
  async history(who, { limit = 50 } = {}) {
    const r = await this.#req(`/history/${encodeURIComponent(who)}?limit=${limit}`);
    if (r.__notFound) fail('NOT_FOUND', 'Unknown address or nick');
    return r.items;
  }

  /** @nick or x… → address. */
  async resolve(who) {
    const s = String(who ?? '').trim();
    if (isAddress(s)) return s;
    const name = normalizeNick(s);
    if (!NICK_RE.test(name)) fail('INVALID_RECIPIENT', 'Recipient must be @nick or an x… address');
    const r = await this.#req(`/nick/${encodeURIComponent(name)}`);
    if (r.__notFound) fail('NICK_NOT_FOUND', `@${name} does not exist`);
    return r.address;
  }

  /** Is a nick free? → { name, status: 'free'|'taken'|'reserved'|'invalid', extraWorkBits, price } */
  async nickStatus(nick) {
    const name = normalizeNick(nick);
    const info = await this.info();
    const base = { name, price: info.nickFee, extraWorkBits: NICK_RE.test(name) ? C.nickExtra(name, info.nickWork) : 0 };
    if (!NICK_RE.test(name)) return { ...base, status: 'invalid' };
    if (C.isReserved(name, info.reserved)) return { ...base, status: 'reserved', owner: info.reservedOwner ?? null };
    const r = await this.#req(`/nick/${encodeURIComponent(name)}`);
    return { ...base, status: r.__notFound ? 'free' : 'taken' };
  }

  async #build(account, to, units, opts) {
    if (opts.memo != null && C.memoProblem?.(opts.memo)) fail('BAD_MEMO', C.memoProblem(opts.memo));
    const kp = account._keypair();
    const info = await this.info();
    const fresh = await this.#req(`/account/${kp.address}`);
    const free = C.freeOf(fresh);
    const have = free.reduce((s, u) => s + C.count(u.ranges), 0);
    if (have < units) fail('INSUFFICIENT_FUNDS', `Need ${formatXPC(units)}, confirmed balance is ${formatXPC(have)}`, { need: units, have });
    let ranges;
    if (opts.pick) {
      // exactly these numbered units (every XPC unit has its own number): they must all be free and yours
      ranges = C.normalize(opts.pick);
      if (C.count(ranges) !== units) fail('BAD_UNITS', `The chosen units count ${C.count(ranges)}, the amount is ${units}`);
    } else {
      try { ranges = C.pickUnits(free, units); } catch { fail('TOO_FRAGMENTED', 'Balance is split into too many pieces; send a part to yourself first'); }
    }
    const work = (await this.#req('/work')).bits + (opts.extraWork ?? 0);
    try {
      return await C.buildX(kp, { net: info.net, work, head: fresh.head, unspent: free }, to, ranges, { hold: opts.hold ?? 0, nick: opts.nick ?? null, memo: opts.memo ?? null, onProgress: opts.onProgress });
    } catch (e) { if (opts.pick) fail('BAD_UNITS', 'Some of the chosen units are not free in this account'); throw e; }
  }

  async #submit(x) {
    const r = await this.#req('/x', x);
    if (r.status === 'ok' || r.status === 'known') return { id: x.z };
    if (r.need) fail('BUSY', 'Network is busy, try again', { detail: r.error });
    fail('REJECTED', 'The network rejected this action', { detail: r.error ?? r.status });
  }

  /** Send XPC. amount: '2.5' (XPC string) or { units }. to: @nick or x…. memo: what the payment is for (≤ 140 chars).
   *  hold: milliseconds the sender can still undo it (up to a day) (an undo window; the recipient gets it after). pick: exactly which
   *  numbered units to send, [[from, to], …] (their count must equal the amount). onProgress(attempts) during work. */
  async send(account, to, amount, { onProgress, hold = 0, memo = null, pick = null } = {}) {
    const units = typeof amount === 'object' ? amount.units : parseXPC(amount);
    const addr = await this.resolve(to);
    if (addr === account.address) fail('SELF_SEND', 'This is your own address');
    return this.#submit(await this.#build(account, addr, units, { onProgress, hold, memo, pick }));
  }

  /** Undo a transfer sent with a hold, while it is not sealed yet. id = the transfer id from send(). */
  async undo(account, id, { onProgress } = {}) {
    const info = await this.info();
    const work = (await this.#req('/work')).bits;
    return this.#submit(await C.buildUndo(account._keypair(), { net: info.net, work, target: id }, { onProgress }));
  }

  /** This account's free numbered units: [{ parent, ranges }] (what pick can choose from). */
  async freeUnits(who) {
    const acc = await this.#req(`/account/${encodeURIComponent(await this.resolve(who))}`);
    return C.freeOf(acc).map((u) => ({ parent: u.parent, ranges: u.ranges }));
  }

  /** Pay an invoice (from parseInvoice): the amount, the address and the memo come from it. */
  async payInvoice(account, invoice, { onProgress } = {}) {
    if (invoice.expires && Date.now() > invoice.expires) fail('EXPIRED', 'This invoice has expired');
    return this.send(account, invoice.to, { units: invoice.units }, { onProgress, memo: invoice.memo });
  }

  /** Payments to an address, newest first. memo: only those with this exact memo (an order number, say). */
  async payments(who, { memo = null, limit = 50 } = {}) {
    const q = new URLSearchParams({ limit: String(limit) });
    if (memo !== null) q.set('memo', memo);
    return (await this.#req(`/payments/${encodeURIComponent(who)}?${q}`)).payments;
  }

  /** Buy a free nick for the network price (1 XPC). Short nicks need more device work. */
  async claimNick(account, nick, { onProgress } = {}) {
    const s = await this.nickStatus(nick);
    if (s.status === 'invalid') fail('INVALID_NICK', 'Nick: a–z, 0–9 and _, up to 32 characters');
    // A reserved nick can only be taken by the network owner (reservedOwner).
    const mine = s.status === 'reserved' && s.owner === account.address && !(await this.#req(`/nick/${encodeURIComponent(s.name)}`)).address;
    if (s.status !== 'free' && !mine) fail(s.status === 'reserved' ? 'NICK_RESERVED' : 'NICK_TAKEN', `@${s.name} is taken`);
    const info = await this.info();
    return this.#submit(await this.#build(account, info.feeAddress, info.nickFee, { nick: { op: 'claim', name: s.name }, extraWork: s.extraWorkBits, onProgress }));
  }

  // ── services & ranks (src/ranks.mjs) ──
  /** Rank and access level of an address or @nick: { address, nick, rank, name, roman, title, level, service } */
  async rank(who) {
    const r = await this.#req(`/rank/${encodeURIComponent(who)}`);
    if (r.__notFound) fail('NOT_FOUND', 'Unknown address or nick');
    return r;
  }
  /** Services: { imperator, services: [...], pending }. status: active | applied | suspended | rejected | closed */
  async services({ status = null } = {}) {
    return this.#req(`/services${status ? `?status=${encodeURIComponent(status)}` : ''}`);
  }
  /** One service with its members. */
  async service(id) {
    const r = await this.#req(`/service/${encodeURIComponent(id)}`);
    if (r.__notFound) fail('NOT_FOUND', 'No such service');
    return r;
  }
  /** Signed rank/service action: op = apply | approve | reject | suspend | restore | close | head | grant | level | revoke | leave | titles | limits | info.
   *  Returns { id } (the action id); for apply, serviceId = id.slice(0, 16). */
  async rankAction(account, op, a = {}, { onProgress } = {}) {
    const info = await this.info();
    const work = (await this.#req('/work')).bits;
    const o = await C.buildRankOp(account._keypair(), { net: info.net, work, op, a }, { onProgress });
    const r = await this.#req('/x', o);
    if (r.status === 'ok' || r.status === 'known') return { id: o.z, serviceId: op === 'apply' ? o.z.slice(0, 16) : a.service ?? null };
    if (r.need) fail('BUSY', 'Network is busy, try again', { detail: r.error });
    fail('REJECTED', r.error ?? 'The network rejected this action', { detail: r.error ?? r.status });
  }

  // ── escrow, service tokens, fair random (src/escrow.mjs, src/tokens.mjs, src/rand.mjs) ──
  async #kindAction(account, kind, op, a, onProgress) {
    const info = await this.info();
    const work = (await this.#req('/work')).bits;
    const o = await C.buildKindOp(account._keypair(), { net: info.net, work, kind, op, a }, { onProgress });
    const r = await this.#req('/x', o);
    if (r.status === 'ok' || r.status === 'known') return { id: o.z };
    if (r.need) fail('BUSY', 'Network is busy, try again', { detail: r.error });
    fail('REJECTED', r.error ?? 'The network rejected this action', { detail: r.error ?? r.status });
  }
  /** Escrow: op = open { to, arbiter, amount (units), until, memo, quiet } | ship { id, note } | dispute { id, note }
   *  | claim { id } | release { id } | refund { id }. The deal id is the id returned by open. */
  async escrow(account, op, a, { onProgress } = {}) { return this.#kindAction(account, 'escrow', op, a, onProgress); }
  async escrowInfo(id) { const r = await this.#req(`/escrow/${id}`); if (r.__notFound) fail('NOT_FOUND', 'No such deal'); return r; }
  async escrowsOf(who) { return (await this.#req(`/escrows/${encodeURIComponent(who)}`)).escrows; }
  /** Token: op = create { symbol, name, decimals, supply, max, mintable } | mint { id, to, amount }
   *  | send { id, to, amount, memo } | burn { id, amount } | freeze { id } | retire { id }. Token id = create id .slice(0, 16).
   *  Anyone with a nick issues a token. From protocol version 3 create locks a refundable deposit (padInfo().deposits.token);
   *  retire — once the issuer holds the whole supply — removes the token and returns the deposit. */
  async token(account, op, a, { onProgress } = {}) {
    const r = await this.#kindAction(account, 'token', op, a, onProgress);
    return op === 'create' ? { ...r, tokenId: r.id.slice(0, 16) } : r;
  }
  async tokens() { return (await this.#req('/tokens')).tokens; }

  /** Launchpad (protocol 3+). Anyone with a nick opens their own launchpad (openLaunchpad, refundable deposit);
   *  `service` below is a launchpad id (padInfo(address).id). Launched tokens have 6 decimals; amounts are in units.
   *  launch(account, { service, symbol, name, about = '', image = '', buy = 0 }) — buy = XPC units for the first buy.
   *  buy(account, id, xpcUnits, minOut) · sell(account, id, tokenUnits, minOut) — on the curve.
   *  poolSwap(account, id, 'XPC' | 'token', amount, minOut) — after graduation.
   *  setLaunchFees(account, { service, feeBps, authorBps }) — the owner of the launchpad.
   *  Use launchQuote first and pass a minOut a little lower (slippage). */
  async launch(account, { service, symbol, name, about = '', image = '', buy = 0 }, { onProgress } = {}) {
    const r = await this.#kindAction(account, 'token', 'launch', { service, symbol, name, about, image, buy }, onProgress);
    return { ...r, tokenId: r.id.slice(0, 16) };
  }
  async buy(account, id, xpc, minOut = 0, { onProgress } = {}) { return this.#kindAction(account, 'token', 'buy', { id, xpc, minOut }, onProgress); }
  async sell(account, id, amount, minOut = 0, { onProgress } = {}) { return this.#kindAction(account, 'token', 'sell', { id, amount, minOut }, onProgress); }
  async poolSwap(account, id, give, amount, minOut = 0, { onProgress } = {}) { return this.#kindAction(account, 'token', 'swap', { id, give, amount, minOut }, onProgress); }
  async setLaunchFees(account, { service, feeBps, authorBps }, { onProgress } = {}) { return this.#kindAction(account, 'token', 'lpcfg', { service, feeBps, authorBps }, onProgress); }
  /** An account's launchpad and relay: { id, open, feeBps?, authorBps?, deposit?, relay, deposits: { token, pad, relay } } */
  async padInfo(who) { return this.#req(`/pad/${encodeURIComponent(who)}`); }
  /** Open (first time locks the deposit) or retune your launchpad. feeBps ≤ 2000 (20 %), authorBps — the token author's share of it. */
  async openLaunchpad(account, { feeBps = 100, authorBps = 3000 } = {}, { onProgress } = {}) {
    const { id } = await this.padInfo(account.address);
    return { ...(await this.#kindAction(account, 'token', 'lpcfg', { service: id, feeBps, authorBps }, onProgress)), padId: id };
  }
  /** Close your launchpad: the deposit comes back; its tokens keep trading without a launchpad fee. */
  async closeLaunchpad(account, { onProgress } = {}) {
    const { id } = await this.padInfo(account.address);
    return this.#kindAction(account, 'token', 'lpclose', { service: id }, onProgress);
  }
  /** Run a messenger relay at url (first time locks the deposit); url '' closes it and returns the deposit. */
  async setRelay(account, url, { onProgress } = {}) { return this.#kindAction(account, 'token', 'relay', { url }, onProgress); }

  // ── shared payments (protocol 3+) ──
  /** Collect XPC for `to`. parts: [{ who, amount }] (fixed payers, each pays exactly their part) or null (anyone chips in).
   *  goal — total units (= sum of parts for a list); until — ms timestamp (1 minute … 90 days ahead). If the goal is not
   *  reached in time, everyone gets their money back automatically. Returns { id }. */
  async openSplit(account, { to, goal, parts = null, until, memo = null }, { onProgress } = {}) {
    const dest = await this.resolve(to);
    const ps = parts ? await Promise.all(parts.map(async (p) => ({ who: await this.resolve(p.who), amount: p.amount }))) : null;
    return this.#kindAction(account, 'token', 'split', { to: dest, goal: ps ? ps.reduce((n, p) => n + p.amount, 0) : goal, parts: ps, until, memo }, onProgress);
  }
  /** Pay into a shared payment (your exact part for a list). */
  async chipIn(account, id, amount, { onProgress } = {}) { return this.#kindAction(account, 'token', 'chip', { id, amount }, onProgress); }
  /** The creator cancels: everyone is refunded. */
  async cancelSplit(account, id, { onProgress } = {}) { return this.#kindAction(account, 'token', 'unsplit', { id }, onProgress); }
  /** Shared payments: status open | done | cancelled | expired; who — creator, payer or recipient (address or @nick). */
  async splits({ status = null, who = null, limit = 100 } = {}) {
    const q = new URLSearchParams({ limit: String(limit) });
    if (status) q.set('status', status);
    if (who) q.set('who', who);
    return (await this.#req(`/splits?${q}`)).splits;
  }
  async split(id) { const r = await this.#req(`/split/${id}`); if (r.__notFound) fail('NOT_FOUND', 'No such shared payment'); return r; }

  async launches({ service = null, status = null, limit = 100 } = {}) {
    const q = new URLSearchParams({ limit: String(limit) });
    if (service) q.set('service', service);
    if (status) q.set('status', status);
    return (await this.#req(`/launches?${q}`)).launches;
  }
  async launchInfo(id) { const r = await this.#req(`/launch/${id}`); if (r.__notFound) fail('NOT_FOUND', 'Not on the launchpad'); return r; }
  async launchQuote(id, { op, amount, give = 'XPC' }) { return (await this.#req(`/launch-quote/${id}?op=${op}&amount=${amount}&give=${give}`)).quote; }

  /** Atomic swaps (network protocol version 2+). Assets are 'XPC' or a token id; amounts in units.
   *  offer(account, { give, giveAmount, want, wantAmount, to = null, days = 7 }) locks what you give;
   *  takeOffer(account, id) swaps both sides in one seal; cancelOffer(account, id) returns what is locked. */
  async offer(account, { give, giveAmount, want, wantAmount, to = null, days = 7 }, { onProgress } = {}) {
    return this.#kindAction(account, 'token', 'offer', { give, giveAmount, want, wantAmount, to, until: Date.now() + Math.round(days * 86_400_000) }, onProgress);
  }
  async takeOffer(account, id, { onProgress } = {}) { return this.#kindAction(account, 'token', 'take', { id }, onProgress); }
  async cancelOffer(account, id, { onProgress } = {}) { return this.#kindAction(account, 'token', 'cancel', { id }, onProgress); }
  async offers({ status = 'open', asset = null, who = null, limit = 100 } = {}) {
    const q = new URLSearchParams({ limit: String(limit) });
    if (status) q.set('status', status);
    if (asset) q.set('asset', asset);
    if (who) q.set('who', who);
    return (await this.#req(`/offers?${q}`)).offers;
  }
  async offerInfo(id) { const r = await this.#req(`/offer/${id}`); if (r.__notFound) fail('NOT_FOUND', 'No such offer'); return r; }
  async tokenInfo(id) { const r = await this.#req(`/token/${id}`); if (r.__notFound) fail('NOT_FOUND', 'No such token'); return r; }
  async tokensOf(who) { return (await this.#req(`/tokens-of/${encodeURIComponent(who)}`)).tokens; }
  /** Fair random: commit { c: hash(secret), note } now; reveal { id, secret } after the next seal is final.
   *  Use makeSecret() for a secret and its c. */
  async rand(account, op, a, { onProgress } = {}) { return this.#kindAction(account, 'rand', op, a, onProgress); }
  async randInfo(id) { const r = await this.#req(`/rand/${id}`); if (r.__notFound) fail('NOT_FOUND', 'No such record'); return r; }

  /** Signs a rank action WITHOUT sending it (for relays such as an admin console). */
  async signRankAction(account, op, a = {}, { onProgress } = {}) {
    const info = await this.info();
    const work = (await this.#req('/work')).bits;
    return C.buildRankOp(account._keypair(), { net: info.net, work, op, a }, { onProgress });
  }
  /** Signs a governance proposal { title, changes, version } or ballot { proposal, choice } WITHOUT sending it. */
  async signGov(account, kind, fields, { onProgress } = {}) {
    const info = await this.info();
    const work = (await this.#req('/work')).bits;
    return C.buildGovOp(account._keypair(), { net: info.net, work, kind, ...fields }, { onProgress });
  }

  // ── stake, governance, guardians, profile (src/stake.mjs, src/gov.mjs, src/guard.mjs, src/profile.mjs) ──
  async #post(o, extra = {}) {
    const r = await this.#req('/x', o);
    if (r.status === 'ok' || r.status === 'known') return { id: o.z, ...extra };
    if (r.need) fail('BUSY', 'Network is busy, try again', { detail: r.error });
    fail('REJECTED', r.error ?? 'The network rejected this action', { detail: r.error ?? r.status });
  }
  async #bits() { return (await this.#req('/work')).bits; }
  /** Validators now, the next set, rules, supply: GET /validators. */
  async validators() { return this.#req('/validators'); }
  /** A validator's public key from its name, address or the key itself. */
  async validatorKey(who) {
    const s = String(who ?? '').trim();
    if (/^[0-9a-f]{5248}$/.test(s)) return s;
    const v = await this.validators();
    const all = [...(v.set ?? []), ...(v.keys ?? [])].filter((k) => k && k.pub);
    const hit = all.find((k) => k.name === s.replace(/^@/, '') || C.addressOf(k.pub) === s);
    if (!hit) fail('NOT_FOUND', `No validator «${s}» — see validators`);
    return hit.pub;
  }
  /** Stake units on a validator (they stay yours, locked to yourself; count from the next epoch). */
  async stake(account, validator, units, { onProgress } = {}) {
    const lock = await this.validatorKey(validator);
    const kp = account._keypair(), info = await this.info();
    const fresh = await this.#req(`/account/${kp.address}`);
    const free = C.freeOf(fresh);
    const have = free.reduce((s, u) => s + C.count(u.ranges), 0);
    if (have < units) fail('INSUFFICIENT_FUNDS', `Need ${formatXPC(units)}, free balance is ${formatXPC(have)}`, { need: units, have });
    const ranges = C.pickUnits(free, units);
    if (!ranges) fail('TOO_FRAGMENTED', 'Balance is split into too many pieces; send a part to yourself first');
    return this.#submit(await C.buildX(kp, { net: info.net, work: await this.#bits(), head: fresh.head, unspent: free }, kp.address, ranges, { lock, onProgress }));
  }
  /** Unlock staked units (from one validator, or any). They mature for the unbonding time before they can be sent. */
  async unstake(account, units, { validator = null, onProgress } = {}) {
    const lock = validator ? await this.validatorKey(validator) : null;
    const kp = account._keypair(), info = await this.info();
    const fresh = await this.#req(`/account/${kp.address}`);
    const staked = (fresh.unspent ?? []).filter((u) => u.final && u.lock && (!lock || u.lock === lock));
    const have = staked.reduce((s, u) => s + C.count(u.ranges), 0);
    if (have < units) fail('INSUFFICIENT_FUNDS', `Staked ${formatXPC(have)}${lock ? ' on this validator' : ''}, asked ${formatXPC(units)}`, { need: units, have });
    const ranges = C.pickUnits(staked, units);
    if (!ranges) fail('TOO_FRAGMENTED', 'Stake is split into too many pieces; unstake in smaller parts');
    return this.#submit(await C.buildX(kp, { net: info.net, work: await this.#bits(), head: fresh.head, unspent: staked }, kp.address, ranges, { source: 'locked', onProgress }));
  }
  /** Proposals, votes and tallies: GET /gov. */
  async gov() { return this.#req('/gov'); }
  /** Propose network changes { parameter: value } and/or a new protocol version (needs stake ≥ proposalMinStake). */
  async propose(account, { title, changes = {}, version = null }, { onProgress } = {}) {
    return this.#post(await this.signGov(account, 'proposal', { title, changes, version }, { onProgress }));
  }
  /** Vote on a proposal (its z): yes | no | abstain. The last vote counts. */
  async vote(account, proposal, choice, { onProgress } = {}) {
    if (!['yes', 'no', 'abstain'].includes(choice)) fail('BAD_CHOICE', 'yes, no or abstain');
    return this.#post(await this.signGov(account, 'ballot', { proposal, choice }, { onProgress }));
  }
  /** Guardians and limits of an address or @nick: { guard, pending, sentToday, recovery, guarding }. */
  async guardInfo(who) {
    const r = await this.#req(`/guard/${encodeURIComponent(who)}`);
    if (r.__notFound) fail('NOT_FOUND', 'Unknown address or nick');
    return r;
  }
  /** Set protection: guardians (@nicks or addresses, up to 5), threshold for recovery, daily limit in units (null = none).
   *  co — a guardian's Account: with it a change to protection already on applies at once, else after the delay. */
  async setGuard(account, { guardians = [], threshold = null, limit = null, co = null }, { onProgress } = {}) {
    const kp = account._keypair(), info = await this.info();
    const addrs = [];
    for (const g of guardians) addrs.push(await this.resolve(g));
    if (addrs.includes(kp.address)) fail('BAD_GUARDIAN', 'You cannot guard yourself');
    const cur = await this.guardInfo(kp.address);
    const n = Math.max(cur.guard?.n ?? 0, cur.pending?.n ?? 0) + 1;
    const th = addrs.length ? (threshold ?? Math.min(2, addrs.length)) : 0;
    let g = await C.buildGuard(kp, { net: info.net, work: await this.#bits(), n, guardians: addrs, threshold: th, limit }, { onProgress });
    if (co) g = { ...g, co: await C.cosign(co._keypair(), 'guard', g.z) };
    return this.#post(g, { delayed: Boolean(cur.guard && !co && (cur.guard.guardians.length || cur.guard.limit !== null)) });
  }
  /** A guardian starts a recovery request: move everything of `who` to `to`. Returns the request (pass it to the other guardians). */
  async recoverRequest(account, who, to, { onProgress } = {}) {
    const info = await this.info();
    const r = await C.buildRecover({ net: info.net, work: await this.#bits(), account: await this.resolve(who), to: await this.resolve(to) }, { onProgress });
    return C.addRecoverSig(r, account._keypair());
  }
  /** Another guardian adds a signature to a recovery request. */
  async signRecover(account, request) { return C.addRecoverSig(request, account._keypair()); }
  /** Send a recovery request with enough guardian signatures. It runs after the recovery delay unless the owner cancels. */
  async submitRecover(request) { return this.#post(request); }
  /** The owner cancels a recovery request against this account. */
  async cancelRecover(account, { onProgress } = {}) {
    const kp = account._keypair(), info = await this.info();
    const g = await this.guardInfo(kp.address);
    if (!g.recovery) fail('NOT_FOUND', 'There is no recovery request for this account');
    return this.#post(await C.buildRCancel(kp, { net: info.net, work: await this.#bits(), target: g.recovery.z }, { onProgress }));
  }
  /** A guardian's second signature over a transfer (X) above the owner's daily limit: returns the X with co filled in.
   *  The X comes from somebody else: show who pays whom and how much, and only then sign. Its z must be the hash of that. */
  async cosignX(account, x) {
    const { co, z, u, i, ...body } = x ?? {};
    if (C.hash(C.canon(body)) !== z || body.net !== (await this.info()).net) fail('BAD_X', 'This transfer does not match its z, or it is from another network');
    return { ...x, co: await C.cosign(account._keypair(), 'x', x.z) };
  }
  /** Profile of an address or @nick: { address, nick, profile, pending }. */
  async profile(who) {
    const r = await this.#req(`/profile/${encodeURIComponent(who)}`);
    if (r.__notFound) fail('NOT_FOUND', 'Unknown address or nick');
    return r;
  }
  /** Set name (≤ 64), bio (≤ 280) and, for a validator key, commission 0–20 %. Fields left undefined keep their value. */
  async setProfile(account, { name, bio, commission } = {}, { onProgress } = {}) {
    const kp = account._keypair(), info = await this.info();
    const cur = await this.profile(kp.address);
    const last = [cur.profile, ...(cur.pending ?? [])].filter(Boolean).sort((a, b) => b.n - a.n)[0] ?? null;
    const p = await C.buildProfile(kp, {
      net: info.net, work: await this.#bits(), n: (last?.n ?? 0) + 1,
      name: name ?? last?.name ?? '', bio: bio ?? last?.bio ?? '', commission: commission === undefined ? (last?.commission ?? null) : commission,
      msg: last && 'msg' in last ? last.msg : undefined,
    }, { onProgress });
    return this.#post(p);
  }

  // ── hash locks (atomic swaps) and multisig vaults — protocol 4 (src/escrow.mjs) ──
  /** Lock XPC for `to` under a SHA-256 hash (64 hex) until a time (ms, ≤ 30 days). `to` (or anyone) takes it with the secret
   *  before then; after it the XPC return to you automatically. Returns { id }. */
  async lock(account, { to, amount, hash, until, memo = '' }, { onProgress } = {}) {
    return this.#kindAction(account, 'escrow', 'lock', { to: await this.resolve(to), amount, hash, until, memo }, onProgress);
  }
  /** Take a lock with its secret (hex). The secret becomes public — that is what makes a cross-chain swap atomic. */
  async unlock(account, id, secret, { onProgress } = {}) { return this.#kindAction(account, 'escrow', 'unlock', { id, secret }, onProgress); }
  /** A lock or a vault or a vault payment by id (same as escrowInfo). */
  async lockInfo(id) { return this.escrowInfo(id); }
  /** Create a vault: members (@nicks or addresses, you included, 2–10), threshold = approvals needed to pay. Returns { id }. */
  async createVault(account, { name, members, threshold }, { onProgress } = {}) {
    const list = [...new Set(await Promise.all(members.map((m) => this.resolve(m))))];
    if (!list.includes(account.address)) list.push(account.address);
    list.sort();
    return this.#kindAction(account, 'escrow', 'vault', { members: list, threshold, name }, onProgress);
  }
  async deposit(account, vault, amount, { onProgress } = {}) { return this.#kindAction(account, 'escrow', 'deposit', { id: vault, amount }, onProgress); }
  /** Propose a payment from a vault (counts as your approval). Returns { id } of the payment. */
  async proposeSpend(account, vault, { to, amount, memo = '' }, { onProgress } = {}) {
    return this.#kindAction(account, 'escrow', 'spend', { id: vault, to: await this.resolve(to), amount, memo }, onProgress);
  }
  async approveSpend(account, spend, { onProgress } = {}) { return this.#kindAction(account, 'escrow', 'approve', { id: spend }, onProgress); }
  async revokeSpend(account, spend, { onProgress } = {}) { return this.#kindAction(account, 'escrow', 'revoke', { id: spend }, onProgress); }

  // ── subscriptions and scheduled payments — protocol 4 ──
  /** Allow `to` to take `amount` units once per `period` ms, `count` times (null = until cancelled). Returns { id }. */
  async subscribe(account, { to, amount, period, count = null, memo = '' }, { onProgress } = {}) {
    return this.#kindAction(account, 'escrow', 'sub', { to: await this.resolve(to), amount, period, count, memo }, onProgress);
  }
  /** The recipient takes this period's payment. */
  async collect(account, id, { onProgress } = {}) { return this.#kindAction(account, 'escrow', 'collect', { id }, onProgress); }
  /** Payer or recipient ends a subscription. */
  async unsubscribe(account, id, { onProgress } = {}) { return this.#kindAction(account, 'escrow', 'unsub', { id }, onProgress); }
  /** Pay `amount` to `to` at time `at` (ms); the XPC leave now and arrive then. Returns { id }. */
  async payLater(account, { to, amount, at, memo = '' }, { onProgress } = {}) {
    return this.#kindAction(account, 'escrow', 'later', { to: await this.resolve(to), amount, at, memo }, onProgress);
  }
  /** Call a scheduled payment back before its time. */
  async recall(account, id, { onProgress } = {}) { return this.#kindAction(account, 'escrow', 'recall', { id }, onProgress); }

  // ── explorer ──
  /** Network stats: GET /stats. */
  async stats() { return this.#req('/stats'); }
  /** Latest actions on the network: GET /recent. */
  async recent() { return this.#req('/recent'); }
  /** One seal (block) header by height. */
  async seal(h) { const r = await this.#req(`/seal/${Number(h)}`); if (r.__notFound) fail('NOT_FOUND', 'No such seal'); return r; }
  /** Any signed object by id with its state: { object, state }. */
  async tx(id) {
    const [o, s] = await Promise.all([this.#req(`/xraw/${encodeURIComponent(id)}`), this.#req(`/x/${encodeURIComponent(id)}`)]);
    if (o.__notFound && s.__notFound) fail('NOT_FOUND', 'No such id');
    return { object: o.__notFound ? null : o, state: s.state ?? null, info: s };
  }
  /** The finality certificate of the latest seal (votes of validators). */
  async checkpoint() { return this.#req('/checkpoint'); }

  // ── messenger (sdk/msg.mjs, sdk/relay.mjs): end-to-end, post-quantum, sealed sender ──
  /** The messenger (sdk/msg.mjs MsgClient) over this node connection. */
  get msg() { return (this._msg ??= new M.MsgClient({ req: (p, b) => this.#req(p, b) })); }
  /** Public messenger keys of an @nick or address: { address, nick, x, k, relay, relayUrl } or null. */
  async msgKeys(who) { return this.msg.keysOf(who); }
  /** Messenger relays open now (anyone's, with a deposit): [{ service, owner, name, url }]; service is the relay id. */
  async relays() { return this.msg.relays(); }
  /** Publish (or rotate) this account's messenger keys in its profile, with the chosen relay (a relay id from relays()). Needs a nick. */
  async publishMsgKeys(account, relay, opts) { return this.#wrap(() => this.msg.publish(account._keypair(), relay, opts)); }
  /** Send a message to an @nick or address: sealed for their keys, delivered to their relay. */
  async sendMessage(account, to, text, opts) { return this.#wrap(() => this.msg.send(account._keypair(), to, text, opts)); }
  /** Read this account's mailbox: opened, signature-checked messages. */
  async inbox(account, opts) { return this.#wrap(() => this.msg.inbox(account._keypair(), opts)); }
  /** Delete read boxes from the relay. */
  async ackMessages(account, ids) { return this.msg.ack(account._keypair(), ids); }
  async #wrap(f) { try { return await f(); } catch (e) { if (e instanceof XChainError) throw e; fail(e.code ?? 'MESSENGER', e.message); } }

  /** A transfer's state now: pending | final | cancelled | rejected | invalid (null when the node does not know it). */
  async state(id) { return (await this.#req(`/x/${id}`)).state ?? null; }

  /** Wait until an action is sealed (final). Throws REJECTED / TIMEOUT. */
  async waitFinal(id, { timeoutMs = 60_000, every = 800 } = {}) {
    const t0 = Date.now();
    while (Date.now() - t0 < timeoutMs) {
      const s = (await this.#req(`/x/${id}`)).state;
      if (s === 'final') return 'final';
      if (s === 'rejected' || s === 'conflict' || s === 'cancelled') fail('REJECTED', 'The network rejected this action', { detail: s });
      await new Promise((r) => setTimeout(r, every));
    }
    fail('TIMEOUT', 'Not sealed in time — check again later');
  }
}

// ───────────── invoices (payment requests) ─────────────
// A shop or service asks for a payment with a link (or the same text in a QR code):
//   xchain:pay?to=x…&units=2500&memo=order%201842&exp=1795999999999&label=Disk%20Cloud[&pub=…&sig=…]
// pub + sig (optional): the shop signs the request with its key, so the payer's wallet can show that the
// request really comes from that address (and nobody changed the amount or the address on the way).
const INVOICE_PREFIX = 'xchain/invoice/v1|';
const invoiceBody = (i) => ({ to: i.to, units: i.units, memo: i.memo, expires: i.expires ?? null, label: i.label ?? '' });

/** Make a payment request. Pass account (the shop's) to sign it. Returns { uri, invoice }. */
async function makeInvoice({ to, units, memo, expires = null, label = '' }, account = null) {
  if (!C.isAddress(to)) fail('BAD_ADDRESS', 'Invoice: to must be an x… address');
  if (!Number.isSafeInteger(units) || units < 1) fail('BAD_AMOUNT', 'Invoice: units must be a positive integer (1 XPC = 1000)');
  if (C.memoProblem?.(memo)) fail('BAD_MEMO', C.memoProblem(memo));
  const invoice = { to, units, memo, expires, label: String(label).slice(0, 64) };
  const q = new URLSearchParams({ to, units: String(units), memo });
  if (expires) q.set('exp', String(expires));
  if (invoice.label) q.set('label', invoice.label);
  if (account) {
    const kp = account._keypair();
    if (kp.address !== to) fail('BAD_SIGNER', 'Invoice: sign with the key of the address that gets paid');
    const sig = await kp.sign(C.hash(INVOICE_PREFIX + C.canon(invoiceBody(invoice))));
    q.set('pub', kp.pub); q.set('sig', sig);
    invoice.signed = true;
  }
  return { uri: `xchain:pay?${q}`, invoice };
}

/** Read a payment request (link or QR text). signed: true only if the signature checks out for the `to` address. */
async function parseInvoice(uri) {
  const s = String(uri || '').trim();
  if (!s.startsWith('xchain:pay?')) fail('BAD_INVOICE', 'Not an xchain payment request');
  const q = new URLSearchParams(s.slice('xchain:pay?'.length));
  const inv = { to: q.get('to'), units: Number(q.get('units')), memo: q.get('memo') ?? '', expires: q.get('exp') ? Number(q.get('exp')) : null, label: q.get('label') ?? '' };
  if (!C.isAddress(inv.to) || !Number.isSafeInteger(inv.units) || inv.units < 1 || C.memoProblem?.(inv.memo)) fail('BAD_INVOICE', 'The payment request is damaged');
  inv.signed = false;
  const pub = q.get('pub'), sig = q.get('sig');
  if (pub && sig) inv.signed = C.addressOf(pub) === inv.to && await C.verifySig(pub, C.hash(INVOICE_PREFIX + C.canon(invoiceBody(inv))), sig);
  inv.expired = Boolean(inv.expires && Date.now() > inv.expires);
  return inv;
}

/** A fresh secret for a hash lock and its SHA-256 hash (both hex): the same hash works in Bitcoin and Ethereum HTLCs. */
async function makeSwapSecret(bytes = 32) {
  const secret = C.randomBytes(bytes);
  return { secret: C.toHex(secret), hash: await sha256Hex(secret) };
}
async function sha256Hex(bytes) { return C.toHex(new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', typeof bytes === 'string' ? C.fromHex(bytes) : bytes))); }

/** A fresh secret for fair random and its commitment c = hash(secret). Keep the secret until you reveal it. */
function makeSecret() {
  const secret = C.toHex(C.randomBytes(32));
  return { secret, c: C.hash(secret) };
}
/** Check a fair-random result yourself: the secret, its commitment and the key of the seal right after the commit. */
const randResult = (secret, sealKey) => C.hash(`xchain/rand/v1|${secret}|${sealKey}`);

return { XChainError, UNIT, formatXPC, parseXPC, isAddress, NICK_RE, normalizeNick, loginDigest, Account, XChain, makeInvoice, parseInvoice, makeSwapSecret, sha256Hex, makeSecret, randResult };
})();

const __login = (() => {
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

const { verifySig, canon, hash, addressOf, isAddress, randomBytes, toHex } = __xcrypto;

const LOGIN_VERSION = 1;
const WEB_WALLET = 'https://xchaincorex.com/login';
const MAX_TTL = 10 * 60_000;
const NEEDS = ['nick', 'minXpc', 'minStake'];
const UNIT = 1000; // 1 XPC = 1000 units

const loginDigest = (m) => hash('xchain/login/v1|' + canon({ kind: m.kind, v: m.v, domain: m.domain, nonce: m.nonce, address: m.address, issuedAt: m.issuedAt }));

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
function createRequest({ domain, callback, statement, need, ttlMs = 5 * 60_000, now = Date.now() } = {}) {
  const req = { kind: 'xchain/login-request', v: LOGIN_VERSION, domain: String(domain), nonce: toHex(randomBytes(24)), issuedAt: now, expiresAt: now + Math.min(ttlMs, MAX_TTL) };
  if (callback) req.callback = String(callback);
  if (statement) req.statement = String(statement);
  if (need && Object.keys(need).length) req.need = need;
  const p = requestProblem(req, { now });
  if (p) throw new Error(p);
  return req;
}

/** null, or why a wallet must refuse to sign this request */
function requestProblem(req, { now = Date.now() } = {}) {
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
const originOf = (req) => `${isLocal(req.domain) ? 'http' : 'https'}://${req.domain}`;

/** the request as one copyable code: xl1.<base64url of the JSON> */
const requestCode = (req) => 'xl1.' + b64u(JSON.stringify(req));
/** a link that opens the web wallet with the request */
const requestLink = (req, wallet = WEB_WALLET) => `${wallet}#${requestCode(req)}`;

/** a request from a code, a wallet link, an xchain: link or the JSON itself */
function parseRequest(text) {
  const t = String(text ?? '').trim();
  const m = t.match(/xl1\.([A-Za-z0-9_-]+)/);
  try { return JSON.parse(m ? unb64u(m[1]) : t); } catch { return null; }
}

/** a person-readable list of what the site asks for */
function describeNeeds(need) {
  if (!need) return [];
  const out = [];
  if (need.nick) out.push('a @nick');
  if (need.minXpc) out.push(`at least ${Number(need.minXpc).toLocaleString('en-US')} XPC`);
  if (need.minStake) out.push(`at least ${Number(need.minStake).toLocaleString('en-US')} XPC staked`);
  return out;
}

// ── proofs ──

/** a proof the wallet signs for this request (the wallet calls account.signLogin(req) directly) */
const proofFields = (req, address) => ({ kind: 'xchain/login', v: 1, domain: req.domain, nonce: req.nonce, address, issuedAt: req.issuedAt });

/**
 * → { ok: true, address } or { ok: false, error }
 *   domain    this site's host; a proof made for any other site is refused
 *   request   the request this site made (its nonce and time window are checked); or pass nonce + maxAgeMs
 * The site must still make sure each nonce is used once (see LoginStore).
 */
async function verifyProof(proof, { domain, request, nonce, maxAgeMs = 5 * 60_000, now = Date.now() } = {}) {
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
async function checkNeeds(address, need, { node = 'https://node.xchaincorex.com' } = {}) {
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
async function deliverProof(req, proof) {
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
const openWalletWindow = ({ width = 460, height = 720 } = {}) => window.open('about:blank', 'xchain-login', `popup,width=${width},height=${height}`);
function signInWithPopup(req, { wallet = WEB_WALLET, width = 460, height = 720, win = null } = {}) {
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
class LoginStore {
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

return { LOGIN_VERSION, WEB_WALLET, loginDigest, createRequest, requestProblem, originOf, requestCode, requestLink, parseRequest, describeNeeds, proofFields, verifyProof, checkNeeds, deliverProof, openWalletWindow, signInWithPopup, LoginStore };
})();

const __cc_intro = (() => {
// xchain · the start-up: ~1 s of signal interference on the real XCHAIN logo while the app's real start-up checks run;
// a check's ✓ appears only after it really passed. Then the screen is cleared and the wallet opens.
// Off when the output is not a terminal (pipe, file, CI) or XCHAIN_NO_INTRO is set; any key or Ctrl+C is handled.

// The title, in the ANSI Shadow letter style. Solid blocks are the face, the box lines are its shadow.
const LOGO_ART = [
  '██╗  ██╗ ██████╗██╗  ██╗ █████╗ ██╗███╗   ██╗',
  '╚██╗██╔╝██╔════╝██║  ██║██╔══██╗██║████╗  ██║',
  ' ╚███╔╝ ██║     ███████║███████║██║██╔██╗ ██║',
  ' ██╔██╗ ██║     ██╔══██║██╔══██║██║██║╚██╗██║',
  '██╔╝ ██╗╚██████╗██║  ██║██║  ██║██║██║ ╚████║',
  '╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝╚═╝  ╚═══╝',
];
const LOGO_W = [...LOGO_ART[0]].length;

const E = '\x1b[';
const fg = (r, g, b) => `${E}38;2;${r};${g};${b}m`;
const WHITE = fg(255, 255, 255), GREY = fg(102, 102, 102), DIM = fg(48, 48, 48), MID = fg(160, 160, 160), RED = fg(181, 72, 63), GREEN = fg(127, 175, 134), RESET = `${E}0m`;
const BG = `${E}48;2;8;8;8m`;
// paint one logo row: the face white (or a grey level), the shadow lines grey
const paintRow = (row, face = WHITE, shade = GREY) => row.replace(/█+/g, (m) => face + m).replace(/[╗╔═║╚╝]+/g, (m) => shade + m);

// a small fixed-seed generator: the interference looks the same on every start (polished, not random noise)
function rng(seed) { let s = seed >>> 0; return () => ((s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32); }

// One damaged frame of the logo. i = intensity 0…1. Only the logo's own glyphs are used for corruption.
function damaged(row, r, i, rnd) {
  let chars = [...row];
  if (rnd() < i * 0.9) chars = chars.map((c) => (c !== ' ' && rnd() < i * 0.22 ? '▓▒░█═║'[Math.floor(rnd() * 6)] : c));
  let shift = rnd() < i * 0.7 ? Math.round((rnd() - 0.5) * 10 * i) : 0;
  // a tear: the right part of the row slides further than the left
  if (rnd() < i * 0.45) { const at = 4 + Math.floor(rnd() * (chars.length - 8)); const d = Math.round((rnd() - 0.3) * 6 * i); chars = [...chars.slice(0, at), ...' '.repeat(Math.max(0, d)), ...chars.slice(at + Math.min(0, d) * -1)]; }
  return { text: chars.join(''), shift };
}

/**
 * steps: [{ label, run: async () => detail, delay? }] — real checks; run() throws to report a failure. A check that blocks
 * the CPU (the crypto self-test) gets a delay past the interference, so the frames stay smooth.
 * Returns the results ({ label, ok, detail }) so the caller can act on them.
 */
async function glitchIntro(steps, { version = '' } = {}) {
  const out = process.stdout;
  let cols = out.columns || 80, rows = out.rows || 24;
  try { const sz = out.getWindowSize?.(); if (sz?.[0] > 0) [cols, rows] = sz; } catch { /* not a tty */ }
  const results = steps.map((s) => ({ label: s.label, ok: null, detail: '' }));
  const runAll = () => Promise.all(steps.map(async (s, k) => {
    await new Promise((r) => setTimeout(r, s.delay ?? 120 + k * 140)); // started one after another, so each line lands on its own
    try { results[k].detail = String((await s.run()) ?? ''); results[k].ok = true; } catch (e) { results[k].detail = e.message; results[k].ok = false; }
  }));
  const fancy = out.isTTY && !process.env.XCHAIN_NO_INTRO && !process.env.NO_COLOR && cols >= LOGO_W + 4 && rows >= 14;
  if (!fancy) { await runAll(); return results; }

  const x0 = Math.max(1, Math.floor((cols - LOGO_W) / 2) + 1), y0 = Math.max(1, Math.floor((rows - 14) / 2));
  const lx = Math.max(1, Math.floor((cols - 56) / 2) + 1);
  let skip = false; const onData = () => { skip = true; };
  const wasRaw = process.stdin.isTTY && process.stdin.isRaw;
  const onCtrlC = (b) => { if (b[0] === 3) { restore(); out.write(`${E}2J${E}H`); process.exit(130); } };
  const restore = () => { process.stdin.off('data', onData); process.stdin.off('data', onCtrlC); if (process.stdin.isTTY && !wasRaw) process.stdin.setRawMode(false); process.stdin.pause(); out.write(`${RESET}${E}?25h`); };
  const onExit = () => restore();
  process.once('exit', onExit);
  if (process.stdin.isTTY) { process.stdin.setRawMode(true); process.stdin.resume(); process.stdin.on('data', onCtrlC); process.stdin.on('data', onData); }

  const rnd = rng(0x5eed);
  const at = (y, x) => `${E}${y};${x}H`;
  const blank = (y) => `${at(y, 1)}${BG}${E}2K`;
  const t0 = Date.now(), GLITCH = 620, MIN = 1000, MAX = 1900;
  const work = runAll();
  let done = false; work.then(() => { done = true; });
  out.write(`${E}?25l${BG}${E}2J`);
  for (let f = 0; ; f++) {
    const t = Date.now() - t0;
    const i = skip ? 0 : t < GLITCH ? Math.max(0, 1 - t / GLITCH) ** 0.7 : 0;
    let s = '';
    // frame 0 and 3: the whole screen flickers (a short bright line sweep, like a CRT re-sync)
    const flicker = !skip && (f === 1 || f === 4);
    for (let r = 0; r < LOGO_ART.length; r++) {
      const y = y0 + r;
      if (i > 0) {
        const { text, shift } = damaged(LOGO_ART[r], r, i, rnd);
        const face = flicker ? MID : r === (f * 3) % 6 && i > 0.5 ? DIM : WHITE;
        const accent = f === 2 && r === 2 ? RED : null; // one red line for one frame, nothing more
        s += blank(y) + at(y, Math.max(1, x0 + shift)) + (accent ? accent + text : paintRow(text, face, i > 0.6 ? DIM : GREY));
      } else s += blank(y) + at(y, x0) + paintRow(LOGO_ART[r]);
    }
    // the line under the logo
    const sub = `post-quantum ledger · ML-DSA-87 + Ed25519${version ? ` · v${version}` : ''}`;
    s += blank(y0 + 7) + at(y0 + 7, Math.max(1, Math.floor((cols - sub.length) / 2) + 1)) + (i > 0.3 ? DIM : GREY) + sub;
    // the real checks, each with its true state
    const sp = '⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏'[f % 10];
    results.forEach((res, k) => {
      const y = y0 + 9 + k;
      const mark = res.ok === null ? MID + sp : res.ok ? GREEN + '✓' : RED + '✗';
      s += blank(y) + at(y, lx) + `${mark} ${WHITE}${res.label.padEnd(9)}${GREY}${(res.ok === null ? '…' : res.detail).slice(0, 44)}`;
    });
    out.write(s + RESET);
    if ((done && t >= MIN) || t >= MAX || (skip && done)) break;
    await new Promise((r) => setTimeout(r, i > 0 ? 45 : 70));
  }
  // a check still running after the time is up is not shown as passed: it keeps going in the background
  await new Promise((r) => setTimeout(r, skip ? 0 : 220));
  restore(); process.off('exit', onExit);
  out.write(`${RESET}${E}2J${E}3J${E}H`);
  return results;
}

return { LOGO_ART, LOGO_W, paintRow, glitchIntro };
})();

const __cc_sys = (() => {
// xchain command center · SYSTEM data: only what the operating system really reports (no invented values).
// Sampled once a second; the UI reads snap(). Zero dependencies.
const { cpus, totalmem, freemem, hostname, type, release, arch, loadavg, platform } = __node_os;
const { statfsSync, readdirSync, statSync, readFileSync } = __node_fs;
const { join } = __node_path;

const HIST = 240;

function createSysMon({ home, every = 1000 } = {}) {
  let prevCpu = cpus().map((c) => c.times), prevProc = process.cpuUsage(), prevAt = Date.now();
  const s = {
    host: hostname(), os: `${type()} ${release()}`, arch: arch(), node: process.version, cores: cpus().length,
    model: (cpus()[0]?.model ?? '').replace(/\(R\)|\(TM\)|CPU|Processor|@.*$|\s+\d+-Core.*$/gi, '').replace(/\s+/g, ' ').trim(),
    cpu: 0, perCore: [], cpuHist: [], temp: null, load: null,
    mem: { total: totalmem(), free: freemem() }, disk: null, dataBytes: null, dataFiles: 0,
    proc: { pid: process.pid, rss: 0, heap: 0, cpu: 0 }, started: Date.now(),
  };
  const sample = () => {
    const now = cpus().map((c) => c.times);
    const per = now.map((t, i) => {
      const p = prevCpu[i] ?? t;
      const busy = (t.user - p.user) + (t.nice - p.nice) + (t.sys - p.sys) + (t.irq - p.irq);
      const all = busy + (t.idle - p.idle);
      return all > 0 ? busy / all : 0;
    });
    prevCpu = now;
    s.perCore = per;
    s.cpu = per.length ? per.reduce((a, b) => a + b, 0) / per.length : 0;
    s.cpuHist.push(s.cpu); if (s.cpuHist.length > HIST) s.cpuHist.shift();
    s.mem = { total: totalmem(), free: freemem() };
    if (platform() !== 'win32') s.load = loadavg();
    const at = Date.now(), pu = process.cpuUsage(prevProc);
    s.proc.cpu = (pu.user + pu.system) / 1000 / Math.max(1, at - prevAt); prevProc = process.cpuUsage(); prevAt = at;
    const m = process.memoryUsage(); s.proc.rss = m.rss; s.proc.heap = m.heapUsed;
    s.temp = readTemp();
  };
  const slow = () => {
    try { const f = statfsSync(home); s.disk = { total: f.blocks * f.bsize, free: f.bavail * f.bsize, path: home }; }
    catch { try { const f = statfsSync(process.cwd()); s.disk = { total: f.blocks * f.bsize, free: f.bavail * f.bsize, path: process.cwd() }; } catch { s.disk = null; } }
    const d = dirSize(home); s.dataBytes = d.bytes; s.dataFiles = d.files;
  };
  let t1, t2;
  return {
    snap: () => s,
    start() { sample(); slow(); t1 = setInterval(sample, every); t2 = setInterval(slow, 30_000); t1.unref?.(); t2.unref?.(); },
    stop() { clearInterval(t1); clearInterval(t2); },
  };
}

// CPU temperature: Linux exposes it in /sys; Windows and macOS do not give it to a normal process → null ("n/a").
function readTemp() {
  if (platform() !== 'linux') return null;
  try {
    let best = null;
    for (const z of readdirSync('/sys/class/thermal')) {
      if (!z.startsWith('thermal_zone')) continue;
      const v = Number(readFileSync(`/sys/class/thermal/${z}/temp`, 'utf8')) / 1000;
      if (Number.isFinite(v) && v > 0 && v < 130) best = Math.max(best ?? 0, v);
    }
    return best;
  } catch { return null; }
}

function dirSize(dir, depth = 0) {
  let bytes = 0, files = 0;
  try {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const p = join(dir, e.name);
      if (e.isDirectory() && depth < 4) { const r = dirSize(p, depth + 1); bytes += r.bytes; files += r.files; }
      else if (e.isFile()) { try { bytes += statSync(p).size; files++; } catch { /* gone */ } }
    }
  } catch { /* no dir yet */ }
  return { bytes, files };
}

return { createSysMon };
})();

const __cc_net = (() => {
// xchain command center · NETWORK data: polled from the xchain node the wallet uses (GET /stats, /status, /recent).
// Everything shown comes from those answers or from what this app itself observed since it started; nothing is made up.
const HIST = 240;

function createNetMon({ nodes, every = 3000 } = {}) {
  const s = {
    online: false, node: null, latency: null, latHist: [], error: null, lastOk: 0, since: Date.now(),
    stats: null, status: null, recent: [], seals: new Map(), events: [], polls: 0,
  };
  let list = nodes(), timer = null, stopped = false, tick = 0;
  const get = async (path) => {
    let lastErr;
    for (const n of [...new Set([s.node, ...list].filter(Boolean))]) {
      const t0 = performance.now();
      try {
        const r = await fetch(n + path, { signal: AbortSignal.timeout(6000) });
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        const j = await r.json();
        s.node = n; return { j, ms: performance.now() - t0 };
      } catch (e) { lastErr = e; }
    }
    throw lastErr ?? new Error('no node configured');
  };
  const poll = async () => {
    list = nodes();
    try {
      const [st, ss] = await Promise.all([get('/stats'), get('/status')]);
      s.stats = st.j; s.status = ss.j; s.online = true; s.error = null; s.lastOk = Date.now(); s.polls++;
      s.latency = Math.min(st.ms, ss.ms); s.latHist.push(s.latency); if (s.latHist.length > HIST) s.latHist.shift();
      for (const x of ss.j.seals ?? []) s.seals.set(x.h, x);
      if (s.stats?.lastSeal) s.seals.set(s.stats.lastSeal.h, { ...s.seals.get(s.stats.lastSeal.h), ...s.stats.lastSeal });
      if (s.seals.size > HIST) for (const h of [...s.seals.keys()].sort((a, b) => a - b).slice(0, s.seals.size - HIST)) s.seals.delete(h);
      const seen = new Set(s.events.map((e) => e.t + e.msg));
      for (const e of ss.j.events ?? []) if (!seen.has(e.t + e.msg)) s.events.push(e);
      s.events.sort((a, b) => a.t - b.t); if (s.events.length > 400) s.events.splice(0, s.events.length - 400);
      if (tick++ % 4 === 0) { try { s.recent = (await get('/recent')).j.items ?? []; } catch { /* keep the last list */ } }
    } catch (e) { s.online = false; s.error = e.message; }
  };
  const loop = async () => { if (stopped) return; await poll(); listeners.forEach((f) => f()); if (!stopped) timer = setTimeout(loop, every); };
  const listeners = new Set();
  return {
    snap: () => s,
    onUpdate: (f) => listeners.add(f),
    refresh: () => { clearTimeout(timer); loop(); },
    start() { stopped = false; loop(); },
    stop() { stopped = true; clearTimeout(timer); },
  };
}

// Derived figures, each from real data: what the node says, or what this app saw while it ran.
function derive(s) {
  const seals = [...s.seals.values()].filter((x) => x.time).sort((a, b) => a.h - b.h);
  const st = s.status, stake = st?.stake, cons = st?.consensus;
  const set = (stake?.set ?? []).map((v) => ({ name: v.name, weight: v.weight, turns: v.turns ?? null, misses: v.misses ?? null, commission: v.commission ?? null }));
  const total = cons?.totalWeight || set.reduce((n, v) => n + v.weight, 0);
  const gaps = seals.slice(1).map((x, i) => (x.time - seals[i].time) / 1000).filter((g) => g > 0);
  const span = seals.length > 1 ? (seals.at(-1).time - seals[0].time) / 60000 : 0;
  const xs = seals.reduce((n, x) => n + (x.xs ?? 0), 0);
  return {
    seals, set, total, quorum: cons?.quorum ?? null, proposer: cons?.proposer ?? null, round: cons?.round ?? 0,
    jailed: stake?.jailed?.length ?? 0, benched: stake?.benched?.length ?? 0,
    epoch: stake?.epoch ?? s.stats?.epoch ?? null, epochLeftMs: stake?.epochLeftMs ?? null, epochMs: stake?.epochMs ?? null,
    peers: st?.peers ?? [], pending: st?.pending ?? null, synced: st ? st.final === st.xs && !(cons?.futureSeals > 0) : null,
    gaps, xsPerMin: span > 0 ? xs / span : null, xsSeen: xs, sealsSeen: seals.length,
  };
}

return { createNetMon, derive };
})();

const __cc_ui = (() => {
// xchain command center · the full-screen terminal workstation (rendering + input only; data comes from cc-sys / cc-net,
// commands from the wallet's own run()). Monochrome. Left: this machine. Centre: the real xchain terminal.
// Right: the network. Bottom: keys and status. Redraws only the rows that changed.
const { readFileSync, writeFileSync, mkdirSync } = __node_fs;
const { dirname } = __node_path;
const { emitKeypressEvents } = __node_readline;
const { createSysMon } = __cc_sys;
const { createNetMon, derive } = __cc_net;
const { LOGO_ART } = __cc_intro;

// ───────────── palette (truecolour) ─────────────
const rgb = (h) => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16)).join(';');
const P = { bg0: '#050505', bg: '#080808', panel: '#0D0D0D', t1: '#FFFFFF', t2: '#A0A0A0', t3: '#666666', br: '#303030', hi: '#D0D0D0', faint: '#1A1A1A', ok: '#7FAF86', bad: '#B5483F', black: '#050505' };
const ST = (fg, bg = P.bg, bold = false) => `38;2;${rgb(fg)};48;2;${rgb(bg)}${bold ? ';1' : ''}`;
const S = {
  t1: ST(P.t1), t1b: ST(P.t1, P.bg, true), t2: ST(P.t2), t3: ST(P.t3), br: ST(P.br), faint: ST(P.faint), hi: ST(P.hi),
  ok: ST(P.ok), bad: ST(P.bad), okb: ST(P.ok, P.bg, true), inv: ST(P.black, P.hi, true), invDim: ST(P.t1, '#262626', true),
  p1: ST(P.t1, P.panel), p1b: ST(P.t1, P.panel, true), p2: ST(P.t2, P.panel), p3: ST(P.t3, P.panel), pbr: ST(P.br, P.panel), pok: ST(P.ok, P.panel), pbad: ST(P.bad, P.panel), pinv: ST(P.black, P.hi, true),
};

// ───────────── a grid of cells ─────────────
class Grid {
  constructor(w, h) { this.w = w; this.h = h; this.ch = new Array(w * h).fill(' '); this.st = new Array(w * h).fill(S.t1); }
  fill(x, y, w, h, st, ch = ' ') { for (let j = y; j < y + h; j++) for (let i = x; i < x + w; i++) this.set(i, j, ch, st); }
  set(x, y, c, st) { if (x < 0 || y < 0 || x >= this.w || y >= this.h || (this.clip && (x < this.clip[0] || x >= this.clip[1]))) return; const k = y * this.w + x; this.ch[k] = c; if (st) this.st[k] = st; }
  put(x, y, s, st, max = Infinity) { let i = 0; for (const c of String(s)) { if (i >= max) break; this.set(x + i, y, c, st); i++; } return i; }
  // segments: [[text, style], …]
  segs(x, y, segs, max = Infinity) { let i = 0; for (const [t, st] of segs) { const n = this.put(x + i, y, t, st, max - i); i += n; if (i >= max) break; } return i; }
  row(y) {
    let out = '', cur = null;
    for (let x = 0; x < this.w; x++) { const k = y * this.w + x; if (this.st[k] !== cur) { cur = this.st[k]; out += `\x1b[0;${cur}m`; } out += this.ch[k]; }
    return out + '\x1b[0m';
  }
}

// ───────────── helpers ─────────────
const vis = (s) => [...String(s)].length;
const cut = (s, n) => (n <= 0 ? '' : vis(s) > n ? [...String(s)].slice(0, Math.max(0, n - 1)).join('') + '…' : String(s));
const padR = (s, n) => cut(s, n) + ' '.repeat(Math.max(0, n - vis(cut(s, n))));
const padL = (s, n) => ' '.repeat(Math.max(0, n - vis(cut(s, n)))) + cut(s, n);
const n0 = (v) => Number(v).toLocaleString('en-US');
const bytes = (b) => (b == null ? 'n/a' : b >= 1e12 ? `${(b / 1e12).toFixed(1)} TB` : b >= 1e9 ? `${(b / 1e9).toFixed(1)} GB` : b >= 1e6 ? `${(b / 1e6).toFixed(1)} MB` : b >= 1e3 ? `${(b / 1e3).toFixed(0)} KB` : `${b} B`);
const dur = (ms) => { const s = Math.max(0, Math.floor(ms / 1000)); const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60); return d ? `${d}d ${h}h` : h ? `${h}h ${String(m).padStart(2, '0')}m` : m ? `${m}m ${String(s % 60).padStart(2, '0')}s` : `${s % 60}s`; };
const short = (ms) => { const s = Math.max(0, ms / 1000); return s < 60 ? `${Math.round(s)}s` : s < 3600 ? `${Math.round(s / 60)}m` : s < 86400 ? `${Math.round(s / 3600)}h` : `${Math.round(s / 86400)}d`; };
const ago = (t) => (t ? `${dur(Date.now() - t)} ago` : '—');
const xpc = (u) => (u == null ? '—' : (u / 1000).toLocaleString('en-US', { minimumFractionDigits: 3, maximumFractionDigits: 3 }));
const pct = (v) => `${Math.round(v * 100)}%`;
// Text from the network can hold emoji or wide characters: map the node's log icons, drop anything not one cell wide.
const ICON = { '🔏': '■', '🗳': '◆', '📜': '›', '🎁': '+', '✅': '✓', '❌': '✗', '⚠': '!', '🔁': '↻', '🔗': '⇄', '📥': '↓', '📤': '↑', '🌱': '·', '⏳': '…', '🚫': '✗', '💤': '·', '🆕': '+' };
const clean = (s) => [...String(s ?? '')].map((c) => {
  if (ICON[c]) return ICON[c];
  const p = c.codePointAt(0);
  if (p < 32 || p === 0x7f || p > 0xffff || p === 0xfe0f || p === 0x200d) return '';
  if ((p >= 0x1100 && p <= 0x115f) || (p >= 0x2600 && p <= 0x27bf) || (p >= 0x2b00 && p <= 0x2bff) || (p >= 0x2e80 && p <= 0xa4cf) || (p >= 0xac00 && p <= 0xd7a3) || (p >= 0xf900 && p <= 0xfaff) || (p >= 0xfe30 && p <= 0xfe4f) || (p >= 0xff00 && p <= 0xff60) || (p >= 0xffe0 && p <= 0xffe6)) return '';
  return c;
}).join('').replace(/\s+/g, ' ').trim();

// Braille area graph: w cells = 2w samples, h rows = 4h levels.
function braille(values, w, h, max) {
  const n = w * 2, v = values.slice(-n); while (v.length < n) v.unshift(null);
  const top = max ?? Math.max(1e-9, ...v.filter((x) => x != null));
  const lv = v.map((x) => (x == null ? 0 : Math.max(x > 0 ? 1 : 0, Math.round((x / top) * h * 4))));
  const L = [0x40, 0x4, 0x2, 0x1], R = [0x80, 0x20, 0x10, 0x8];
  const rows = [];
  for (let r = 0; r < h; r++) {
    let line = '';
    for (let c = 0; c < w; c++) {
      let b = 0; const base = (h - 1 - r) * 4;
      for (let k = 0; k < 4; k++) { if (lv[c * 2] > base + k) b |= L[k]; if (lv[c * 2 + 1] > base + k) b |= R[k]; }
      line += String.fromCharCode(0x2800 + b);
    }
    rows.push(line);
  }
  return rows;
}
const bar = (part, n, on = '█', off = '░') => { const k = Math.max(0, Math.min(n, Math.round(part * n))); return [on.repeat(k), off.repeat(n - k)]; };
// a 3×5 pixel font for the clock, drawn with half blocks into 3 text rows
const DIG = { 0: ['###', '#.#', '#.#', '#.#', '###'], 1: ['.#.', '##.', '.#.', '.#.', '###'], 2: ['###', '..#', '###', '#..', '###'], 3: ['###', '..#', '.##', '..#', '###'], 4: ['#.#', '#.#', '###', '..#', '..#'], 5: ['###', '#..', '###', '..#', '###'], 6: ['###', '#..', '###', '#.#', '###'], 7: ['###', '..#', '.#.', '.#.', '.#.'], 8: ['###', '#.#', '###', '#.#', '###'], 9: ['###', '#.#', '###', '..#', '###'], ':': ['.', '#', '.', '#', '.'] };
function bigText(s) {
  const px = [0, 1, 2, 3, 4, 5].map((r) => [...s].map((c) => (DIG[c]?.[r] ?? '.'.repeat((DIG[c]?.[0] ?? '...').length))).join('.'));
  return [0, 2, 4].map((r) => [...px[r]].map((_, i) => { const a = px[r][i] === '#', b = px[r + 1]?.[i] === '#'; return a && b ? '█' : a ? '▀' : b ? '▄' : ' '; }).join(''));
}
// ANSI from the wallet's own output → segments in this palette
function ansiSegs(line) {
  const segs = []; let st = S.t1, inv = false;
  const parts = String(line).split(/\x1b\[([0-9;]*)m/);
  for (let i = 0; i < parts.length; i++) {
    if (i % 2 === 0) { if (parts[i]) segs.push([clean2(parts[i]), inv ? S.inv : st]); continue; }
    const c = parts[i];
    if (c === '' || c === '0') { st = S.t1; inv = false; continue; }
    if (c === '7' || c.startsWith('48;5;231')) { inv = true; continue; }
    if (c.startsWith('48;5;238')) { inv = false; st = S.invDim; continue; }
    const m = /38;5;(\d+)/.exec(c);
    if (m) { const g = Number(m[1]); st = g === 231 || g >= 250 ? (c.includes('1;') || c.startsWith('1') ? S.t1b : S.t1) : g >= 243 ? S.t2 : S.t3; continue; }
    if (c === '1') st = S.t1b; else if (c === '2') st = S.t3;
  }
  return segs;
}
const clean2 = (s) => [...s].filter((c) => { const p = c.codePointAt(0); return p >= 32 && p !== 0x7f && p <= 0xffff && p !== 0xfe0f; }).join('');
// wrap segments to width w
function wrapSegs(segs, w) {
  const lines = [[]]; let len = 0;
  for (const [t, st] of segs) {
    for (const c of t) { if (len >= w) { lines.push([]); len = 0; } const L = lines.at(-1); if (L.length && L.at(-1)[1] === st) L.at(-1)[0] += c; else L.push([c, st]); len++; }
  }
  return lines;
}

// a section header in the eDEX manner: a small caps title, a thin rule, a tag on the right
const head = (g, x, y, w, title, tag = '', tagSt = S.t3) => {
  g.put(x, y, '▌', S.hi); g.put(x + 2, y, title, S.t1b);
  const tw = vis(tag); g.put(x + 3 + vis(title), y, '─'.repeat(Math.max(0, w - vis(title) - tw - 5)), S.br);
  if (tag) g.put(x + w - tw, y, tag, tagSt);
};
// ───────────── the command center ─────────────
async function commandCenter(ctx) {
  const out = process.stdout, inp = process.stdin;
  const sys = createSysMon({ home: ctx.home });
  const net = createNetMon({ nodes: ctx.nodes });
  const histFile = ctx.histFile;
  let hist = []; try { hist = readFileSync(histFile, 'utf8').split('\n').filter(Boolean).slice(-500); } catch { /* first run */ }
  const term = { lines: [], scroll: 0, input: '', cur: 0, hi: null, busy: null, spin: '', blink: true, saved: '' };
  let focus = 'term', zoom = false, page = 0, logScroll = 0, quitArm = 0, prev = [], W = 0, H = 0, dirty = true, alive = true, flash = null;
  const t0 = Date.now();

  const say = (segs) => { term.lines.push(Array.isArray(segs) ? segs : ansiSegs(segs)); if (term.lines.length > 2000) term.lines.splice(0, term.lines.length - 2000); if (term.scroll) term.scroll++; dirty = true; };
  const banner = () => {
    for (const l of LOGO_ART) say([['  ', S.t1], ...l.match(/█+|[^█]+/g).map((p) => [p, p[0] === '█' ? S.t1b : S.t3])]);
    say([['']]);
    say([['  XCHAIN COMMAND CENTER ', S.t1b], [`v${ctx.version}`, S.t3], ['  ·  ML-DSA-87 + Ed25519', S.t3]]);
    say([['  wallet ', S.t3], [ctx.walletName ?? '—', S.t1], ['   ', S.t3], [ctx.who(), S.t1b], ['   keys stay on this computer', S.t3]]);
    say([['  type ', S.t3], ['help', S.t1], [' for commands · ', S.t3], ['Tab', S.t1], [' completes · ', S.t3], ['↑↓', S.t1], [' history · ', S.t3], ['F6', S.t1], [' classic menu', S.t3]]);
    say([['']]);
  };
  banner();

  const prompt = () => [[`xchain://`, S.t3], [ctx.who(), S.t1b], [' › ', S.t2]];
  const exec = async (line, { echo = true } = {}) => {
    const l = line.trim();
    if (echo) say([...prompt(), [line, S.t1]]);
    if (!l) return;
    if (hist.at(-1) !== l) { hist.push(l); try { mkdirSync(dirname(histFile), { recursive: true }); writeFileSync(histFile, hist.slice(-500).join('\n') + '\n'); } catch { /* read-only home */ } }
    if (l === 'clear' || l === 'cls') { term.lines = []; term.scroll = 0; return; }
    if (l === 'exit' || l === 'quit' || l === 'lock') { quit(); return; }
    if (l === 'menu') { await classic(); return; }
    if (l === 'banner') { banner(); return; }
    term.busy = l; term.spin = ''; dirty = true;
    const started = Date.now();
    try { await ctx.run(l); }
    catch (e) { say([['  ✗ ', S.bad], [String(e.message), S.t1], ...(e.detail && e.detail !== e.message ? [[` (${e.detail})`, S.t3]] : [])]); }
    finally { term.busy = null; term.spin = ''; dirty = true; if (Date.now() - started > 1500) say([[`  · ${((Date.now() - started) / 1000).toFixed(1)} s`, S.t3]]); }
    if (/^(send|undo|nick|split|token)\b/.test(l)) net.refresh();
  };

  // ───── layout + drawing ─────
  const draw = () => {
    // Windows Terminal (ConPTY) does not always send a resize event: ask the console for its real size on every frame
    let cw = out.columns || 100, ch = out.rows || 30;
    try { const sz = out.getWindowSize?.(); if (sz?.[0] > 0 && sz?.[1] > 0) { [cw, ch] = sz; out.columns = cw; out.rows = ch; } } catch { /* not a tty */ }
    if ((W && cw !== W) || (H && ch !== H)) { prev = []; out.write('[0m[2J'); }
    W = cw; H = ch;
    const g = new Grid(W, H); g.fill(0, 0, W, H, S.t1);
    const ss = sys.snap(), ns = net.snap(), d = derive(ns);
    const compact = W < 110 || H < 26;
    // top bar
    g.fill(0, 0, W, 1, S.t1);
    let x = g.segs(0, 0, [[' XCHAIN ', S.inv], [' COMMAND CENTER', S.t2], [`  v${ctx.version}`, S.t3]]);
    const now = new Date(), clock = now.toTimeString().slice(0, 8), date = now.toISOString().slice(0, 10);
    const right = [[date + ' ', S.t3], [clock + ' ', S.t1b]];
    const live = ns.online ? [['● ', S.ok], ['LIVE', S.t1b]] : [['○ ', S.bad], [ns.polls ? 'OFFLINE' : 'CONNECTING', S.t1b]];
    const mid = [...live, ['  ', S.t3], [ns.stats ? (ns.stats.main ? 'MAINNET' : 'TESTNET') : '—', S.t1], ['  ·  SEAL ', S.t3], [ns.stats ? '#' + n0(ns.stats.height) : '—', S.t1], ['  ·  ', S.t3], [d.synced == null ? '—' : d.synced ? 'IN SYNC' : 'CATCHING UP', d.synced === false ? S.bad : S.t2]];
    const midW = mid.reduce((n, [t]) => n + vis(t), 0);
    if (W - x - 22 > midW + 4) g.segs(Math.max(x + 2, Math.floor((W - midW) / 2)), 0, mid);
    g.segs(W - 21, 0, right);
    g.put(0, 1, '─'.repeat(W), S.faint);
    // bottom: keys + status
    const keysY = H - 2, statY = H - 1;
    g.put(0, keysY - 1, '─'.repeat(W), S.faint);
    const KEYS = [['F1', 'HELP'], ['F2', 'BALANCE'], ['F3', 'HISTORY'], ['F4', 'NETWORK'], ['F5', 'REFRESH'], ['F6', 'MENU'], ['F7', 'LOG'], ['F8', compact ? 'PANEL' : zoom ? 'PANELS' : 'ZOOM'], ['F10', 'EXIT']];
    let kx = 1;
    for (const [k, l] of KEYS) { if (kx + k.length + l.length + 4 > W - 1) break; kx += g.segs(kx, keysY, [[` ${k} `, S.invDim], [` ${l}`, S.t2]]) + 2; }
    const mod = focus === 'log' ? 'NODE LOG' : compact && page ? ['', 'SYSTEM', 'NETWORK'][page] : 'TERMINAL';
    const stL = [[' ', S.t3], [mod, S.t1b], ['  ·  ', S.t3], [ctx.walletName ?? '', S.t2], ['  ·  ', S.t3], [ns.node ? ns.node.replace(/^https?:\/\//, '') : 'no node', S.t2], [ns.latency != null ? `  ${Math.round(ns.latency)} ms` : '', S.t3]];
    const hint = flash && Date.now() < flash.until ? [[flash.text + ' ', flash.st ?? S.t1]] : focus === 'log' ? [['↑↓ scroll  ·  Esc back ', S.t3]] : [['Tab complete  ·  ↑↓ history  ·  PgUp/PgDn scroll  ·  Ctrl+C interrupt ', S.t3]];
    g.segs(0, statY, stL, W);
    const hw = hint.reduce((n, [t]) => n + vis(t), 0); const sl = stL.reduce((n, [t]) => n + vis(t), 0);
    if (W - sl - 2 > hw) g.segs(W - hw, statY, hint);

    const top = 2, bot = keysY - 2, bh = bot - top + 1;
    if (compact) {
      g.clip = [1, W - 1];
      if (page === 1) drawSystem(g, 1, top, W - 2, bh, ss, true);
      else if (page === 2) drawNetwork(g, 1, top, W - 2, bh, ns, d, true);
      else drawTerm(g, 0, top, W, bh);
      g.clip = null;
    } else if (zoom) drawTerm(g, 0, top, W, bh);
    else {
      const L = Math.max(28, Math.min(38, Math.round(W * 0.2))), R = Math.max(34, Math.min(46, Math.round(W * 0.24)));
      g.clip = [1, 1 + L]; drawSystem(g, 1, top, L, bh, ss, false);
      g.clip = [W - R - 1, W - 1]; drawNetwork(g, W - R - 1, top, R, bh, ns, d, false);
      g.clip = null; drawTerm(g, L + 2, top, W - L - R - 4, bh);
      for (let y = top; y <= bot; y++) { g.set(L + 1, y, ' ', S.t1); g.set(W - R - 2, y, ' ', S.t1); }
    }
    // paint
    const rows = []; for (let y = 0; y < H; y++) rows.push(g.row(y));
    let buf = '\x1b[?25l';
    for (let y = 0; y < H; y++) if (rows[y] !== prev[y]) buf += `\x1b[${y + 1};1H${rows[y]}`;
    if (buf.length > 6) out.write(buf);
    prev = rows; dirty = false;
  };

  // a section header in the eDEX manner: a small caps title, a thin rule, a tag on the right

  const kv = (g, x, y, w, k, v, vst = S.t1, kw = 9) => { g.put(x, y, padR(k, kw), S.t3); g.put(x + kw, y, cut(v, w - kw), vst); };

  function drawSystem(g, x, y, w, h, s, wide) {
    const end = y + h; let r = y;
    const sec = (need) => r + need <= end;
    // clock
    if (sec(6)) {
      const t = new Date(); const hhmm = t.toTimeString().slice(0, 5);
      head(g, x, r++, w, 'SYSTEM', s.host ? cut(s.host, Math.max(6, w - 12)) : '');
      const big = bigText(hhmm);
      big.forEach((l, i) => g.put(x + 1, r + i, l, S.t1b));
      const bx = x + 1 + vis(big[0]) + 1, day = t.toLocaleDateString('en-US', { weekday: 'short' }).toUpperCase(), date = `${t.getFullYear()}-${String(t.getMonth() + 1).padStart(2, '0')}-${String(t.getDate()).padStart(2, '0')}`;
      g.put(bx, r + 2, String(t.getSeconds()).padStart(2, '0'), S.t2);
      if (x + w - (bx + 3) >= 10) { g.put(bx + 4, r, day, S.t3); g.put(bx + 4, r + 1, date, S.t2); r += 4; }
      else { r += 4; kv(g, x, r++, w, 'DATE', `${day} ${date}`, S.t2); }
      kv(g, x, r++, w, 'OS', `${s.os} ${s.arch}`, S.t2);
      if (sec(1)) kv(g, x, r++, w, 'UPTIME', dur(Date.now() - s.started), S.t1);
      if (sec(1)) kv(g, x, r++, w, 'RUNTIME', `node ${s.node}`, S.t2);
      r++;
    }
    if (sec(5)) {
      head(g, x, r++, w, 'CPU', `${s.cores} cores`);
      g.put(x, r, padR(s.model || '—', w - 6), S.t3); g.put(x + w - 4, r++, padL(pct(s.cpu), 4), S.t1b);
      const gh = h >= 34 ? 3 : 2;
      if (sec(gh)) { braille(s.cpuHist, w, gh, 1).forEach((l, i) => g.put(x, r + i, l, S.hi)); r += gh; }
      const cols = 2, cw = Math.floor((w - 1) / cols), max = Math.min(s.perCore.length, wide ? 16 : h >= 40 ? 12 : 8);
      for (let i = 0; i < max && sec(1); i += cols) {
        for (let c = 0; c < cols && i + c < max; c++) {
          const v = s.perCore[i + c], bw = cw - 9, [on, off] = bar(v, bw, '▮', '▯');
          g.segs(x + c * (cw + 1), r, [[padL(String(i + c + 1), 2) + ' ', S.t3], [on, v > 0.85 ? S.bad : S.hi], [off, S.br], [padL(pct(v), 5), S.t2]]);
        }
        r++;
      }
      if (sec(1)) kv(g, x, r++, w, 'TEMP', s.temp != null ? `${s.temp.toFixed(0)} °C` : 'n/a on this OS', s.temp != null ? S.t1 : S.t3);
      if (s.load && sec(1)) kv(g, x, r++, w, 'LOAD', s.load.map((v) => v.toFixed(2)).join('  '), S.t2);
      r++;
    }
    if (sec(4)) {
      const used = s.mem.total - s.mem.free, p = used / s.mem.total;
      head(g, x, r++, w, 'MEMORY', bytes(s.mem.total));
      // a dot field: every cell is 1/N of the RAM
      const rows2 = h >= 36 ? 2 : 1, cells = w * rows2, k = Math.round(p * cells);
      for (let j = 0; j < rows2; j++) for (let i = 0; i < w; i++) { const n = j * w + i; g.set(x + i, r + j, n < k ? '▪' : '·', n < k ? S.hi : S.br); }
      r += rows2;
      if (sec(1) && w >= 34) g.segs(x, r++, [['USED ', S.t3], [bytes(used), S.t1], [`  ${pct(p)}`, S.t2], ['   FREE ', S.t3], [bytes(s.mem.free), S.t2]]);
      else if (sec(2)) { g.segs(x, r++, [[padR('USED', 9), S.t3], [bytes(used), S.t1], [`  ${pct(p)}`, S.t2]]); kv(g, x, r++, w, 'FREE', bytes(s.mem.free), S.t2); }
      r++;
    }
    if (s.disk && sec(4)) {
      const used = s.disk.total - s.disk.free, p = used / s.disk.total;
      head(g, x, r++, w, 'STORAGE', cut(s.disk.path.replace(/\\/g, '/').replace(/^.*\/(\.?[^/]+)$/, '…/$1'), 16));
      const [on, off] = bar(p, w - 6, '━', '─'); g.segs(x, r++, [[on, S.hi], [off, S.br], [padL(pct(p), 6), S.t1b]]);
      if (sec(1)) g.segs(x, r++, [[padR('USED', 9), S.t3], [bytes(used), S.t1], [' / ', S.t3], [bytes(s.disk.total), S.t2]]);
      if (sec(1)) kv(g, x, r++, w, 'FREE', bytes(s.disk.free), S.t2);
      if (sec(1)) kv(g, x, r++, w, 'WALLET', s.dataBytes != null ? `${bytes(s.dataBytes)} · ${s.dataFiles} files` : 'n/a', S.t2);
      r++;
    }
    if (sec(3)) {
      head(g, x, r++, w, 'PROCESS', `pid ${s.proc.pid}`);
      g.segs(x, r++, [['xchain ', S.t1], ['wallet', S.t3], [padL(`cpu ${(s.proc.cpu * 100).toFixed(1)}%`, w - 13), S.t2]]);
      if (sec(1)) g.segs(x, r++, [['rss ', S.t3], [bytes(s.proc.rss), S.t2], ['  heap ', S.t3], [bytes(s.proc.heap), S.t2]]);
    }
  }

  function drawNetwork(g, x, y, w, h, ns, d, wide) {
    if (focus === 'log') return drawLog(g, x, y, w, h, ns);
    const end = y + h; let r = y; const sec = (need) => r + need <= end;
    const st = ns.stats;
    // NETWORK
    head(g, x, r++, w, 'NETWORK', ns.online ? '● LIVE' : ns.polls ? '○ OFFLINE' : '○ …', ns.online ? S.ok : S.bad);
    if (!st) { g.put(x, r++, cut(ns.error ? `no node answered: ${ns.error}` : 'connecting…', w), S.t3); r++; }
    else {
      kv(g, x, r++, w, 'CHAIN', `${st.main ? 'mainnet' : 'testnet'} · ${st.ticker ?? 'XPC'}`, S.t1);
      if (sec(1)) kv(g, x, r++, w, 'NET ID', `${st.net.slice(0, 10)}…${st.net.slice(-6)}`, S.t2);
      if (sec(1)) g.segs(x, r++, [[padR('SEAL', 9), S.t3], ['#' + n0(st.height), S.t1b], [`  ${ago(st.lastSeal?.time)}`, S.t2]]);
      if (sec(1) && st.heartbeatMs) {
        const p = Math.min(1, (Date.now() - (st.lastSeal?.time ?? Date.now())) / st.heartbeatMs), [on, off] = bar(p, w - 15, '━', '─');
        g.segs(x, r++, [[padR('NEXT', 9), S.t3], [on, S.hi], [off, S.br], [padL(`≤${Math.round(st.heartbeatMs / 1000)}s`, 6), S.t3]]);
      }
      if (sec(1) && d.epoch != null) kv(g, x, r++, w, 'EPOCH', `${d.epoch}${d.epochLeftMs != null ? ` · next in ${dur(d.epochLeftMs - (Date.now() - ns.lastOk))}` : ''}`, S.t2);
      if (sec(1)) kv(g, x, r++, w, 'SUPPLY', `${xpc(st.circulating)} XPC`, S.t2);
      if (sec(1)) kv(g, x, r++, w, 'ACCOUNTS', `${n0(st.holders)} holders · ${n0(st.nicks)} nicks`, S.t2);
      if (sec(1)) kv(g, x, r++, w, 'PENDING', d.pending != null ? `${d.pending} waiting at the node` : 'n/a', S.t2);
      r++;
    }
    // VALIDATORS
    if (d.set.length && sec(3)) {
      head(g, x, r++, w, 'VALIDATORS', `${d.set.length} active${d.jailed ? ` · ${d.jailed} jailed` : ''}`);
      const nw = Math.max(8, w - 25);
      for (const v of d.set.slice(0, wide ? 21 : 7)) {
        if (!sec(1)) break;
        const p = d.total ? v.weight / d.total : 0, [on, off] = bar(p, 6, '━', '─'), me = v.name === d.proposer;
        g.segs(x, r++, [[me ? '▸ ' : '  ', S.t1b], [padR(clean(v.name), nw), me ? S.t1b : S.t2], [padL(`${(p * 100).toFixed(1)}%`, 6), S.t1], [' ', S.t1], [on, S.hi], [off, S.br], [padL(v.turns != null ? `${v.turns}/${v.misses}` : '', 7), v.misses ? S.bad : S.t3]]);
      }
      if (sec(1) && d.quorum && d.total) g.segs(x, r++, [['  quorum ', S.t3], [`${((d.quorum / d.total) * 100).toFixed(1)}%`, S.t2], ['  ·  turns/missed', S.t3]]);
      r++;
    }
    // P2P
    if (ns.status && sec(3)) {
      const inn = d.peers.filter((p) => !p.outbound).length;
      head(g, x, r++, w, 'P2P', `via ${clean(ns.status.id ?? 'node')}`);
      g.segs(x, r++, [[padR('PEERS', 9), S.t3], [String(d.peers.length), S.t1b], [`  in ${inn} · out ${d.peers.length - inn}`, S.t2]]);
      for (const p of d.peers.slice(0, wide ? 12 : 4)) { if (!sec(1)) break; g.segs(x, r++, [[p.outbound ? ' → ' : ' ← ', S.t3], [padR(clean(p.validator ?? p.key), w - 22), S.t2], [padL(p.key.slice(0, 8), 9), S.t3], [p.outbound ? ' out' : '  in', S.t3]]); }
      r++;
    }
    // ACTIVITY
    if (d.seals.length && sec(5)) {
      head(g, x, r++, w, 'ACTIVITY', `${d.sealsSeen} seals seen`);
      const gh = h >= 40 ? 3 : 2;
      const top = Math.max(0, ...d.seals.map((s) => s.xs ?? 0));
      if (top > 0) braille(d.seals.map((s) => s.xs ?? 0), w, gh, top).forEach((l, i) => g.put(x, r + i, l, S.hi));
      else { g.put(x, r + gh - 1, '⣀'.repeat(w), S.br); g.put(x, r + gh - 2, cut('no transfers in the seals seen · heartbeats only', w), S.t3); }
      r += gh;
      g.segs(x, r++, [['tx per seal', S.t3], [padL(`${d.xsSeen} tx · ${d.xsPerMin != null ? d.xsPerMin.toFixed(2) : '—'}/min`, w - 11), S.t2]]);
      for (const it of ns.recent.slice(0, wide ? 10 : 3)) {
        if (!sec(1)) break;
        const who = it.toNick ? '@' + it.toNick : it.to ? it.to.slice(0, 9) + '…' : '';
        g.segs(x, r++, [[padR(clean(it.kind ?? 'tx'), 8), S.t3], [padL(xpc(it.amount), 12), S.t1], [' ', S.t1], [padR(clean(who), w - 25), S.t2], [padL(short(Date.now() - it.time), 4), S.t3]]);
      }
      r++;
    }
    // NODE LOG (fills what is left; F7 gives it the whole column and scrolls it)
    if (sec(3)) drawLog(g, x, r, w, end - r, ns);
  }
  function drawLog(g, x, y, w, h, ns) {
    let r = y;
    head(g, x, r++, w, 'NODE LOG', focus === 'log' ? 'SCROLL ↑↓ · ESC' : `${ns.events.length} events`, focus === 'log' ? S.t1b : S.t3);
    const lines = [];
    for (const e of ns.events) { const t = new Date(e.t).toTimeString().slice(0, 8); for (const l of wrapSegs([[t + ' ', S.t3], [clean(e.msg), S.t2]], w)) lines.push(l); }
    if (!lines.length) lines.push([[ns.online ? 'the node has not logged anything yet' : 'no node answered', S.t3]]);
    const room = y + h - r; const maxS = Math.max(0, lines.length - room); logScroll = Math.min(logScroll, maxS);
    for (const l of lines.slice(Math.max(0, lines.length - room - logScroll), lines.length - logScroll)) g.segs(x, r++, l, w);
  }

  function drawTerm(g, x, y, w, h) {
    // frame: corner brackets + faint rules
    const F = S.br, x2 = x + w - 1, y2 = y + h - 1;
    g.put(x, y, '┌' + '─'.repeat(w - 2) + '┐', S.faint); g.put(x, y2, '└' + '─'.repeat(w - 2) + '┘', S.faint);
    for (let j = y + 1; j < y2; j++) { g.set(x, j, '│', S.faint); g.set(x2, j, '│', S.faint); }
    for (const [cx, cy, a] of [[x, y, '┌─'], [x2 - 1, y, '─┐'], [x, y2, '└─'], [x2 - 1, y2, '─┘']]) g.put(cx, cy, a, S.hi);
    const ns = net.snap();
    const tag = `${ns.stats ? (ns.stats.main ? 'main' : 'test') : '—'} · ${ns.online ? 'online' : 'offline'} `;
    const room2 = w - vis(tag) - 9; // the title never runs into the tag
    const title = [[' TERMINAL ', S.inv], ['  xchain://', S.t3], [ctx.who(), S.t1b], [' ', S.t3]];
    g.segs(x + 3, y, title, Math.max(10, room2));
    if (room2 >= 22) g.put(x2 - vis(tag) - 3, y, ' ' + tag, ns.online ? S.t2 : S.bad);
    const ix = x + 2, iw = w - 4, top = y + 1, bot = y2 - 1, room = bot - top + 1;
    // all lines wrapped
    const lines = [];
    for (const l of term.lines) for (const s of wrapSegs(l.length ? l : [['', S.t1]], iw)) lines.push(s);
    // the live line: spinner while busy, else the prompt
    const live = [];
    if (term.busy) {
      const sp = '⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏'[Math.floor(Date.now() / 90) % 10];
      live.push(...wrapSegs([[` ${sp} `, S.t1b], [strip(term.spin) || term.busy, S.t2]], iw));
    } else {
      const pr = prompt(), pw = pr.reduce((n, [t]) => n + vis(t), 0);
      const before = term.input.slice(0, term.cur), at = term.input[term.cur] ?? ' ', after = term.input.slice(term.cur + 1);
      const segs = [...pr, [before, S.t1], [at, term.blink && focus === 'term' ? S.inv : S.t1], [after, S.t1]];
      const hint = !term.input && term.lines.length < 12 ? [['  type help', S.t3]] : [];
      live.push(...wrapSegs([...segs, ...hint], iw));
      void pw;
    }
    const all = [...lines, ...live];
    const maxS = Math.max(0, all.length - room); term.scroll = Math.min(term.scroll, maxS);
    const view = all.slice(Math.max(0, all.length - room - term.scroll), all.length - term.scroll);
    view.forEach((l, i) => g.segs(ix, top + i, l, iw));
    if (term.scroll) { const tag2 = ` ↑ ${term.scroll} lines · Esc to bottom `; g.put(x2 - vis(tag2) - 2, y2, tag2, S.inv); }
  }
  const strip = (s) => String(s).replace(/\x1b\[[0-9;]*m/g, '');

  // ───── input ─────
  const CMDS = ctx.commands;
  const complete = () => {
    const [hits, cur] = ctx.complete(term.input);
    if (!hits.length) return;
    if (hits.length === 1) { term.input = term.input.slice(0, term.input.length - cur.length) + hits[0] + ' '; term.cur = term.input.length; return; }
    let pre = hits[0]; for (const h2 of hits) while (!h2.startsWith(pre)) pre = pre.slice(0, -1);
    if (pre.length > cur.length) { term.input = term.input.slice(0, term.input.length - cur.length) + pre; term.cur = term.input.length; return; }
    say([...prompt(), [term.input, S.t1]]); say([['  ' + hits.join('   '), S.t2]]);
  };
  void CMDS;
  const fkey = (name) => {
    if (term.busy && ['f1', 'f2', 'f3', 'f4', 'f6'].includes(name)) { flash = { text: 'a command is running · Ctrl+C to detach', until: Date.now() + 2500, st: S.t1 }; return; }
    if (name === 'f1') exec('help');
    else if (name === 'f2') exec('balance');
    else if (name === 'f3') exec('history 12');
    else if (name === 'f4') exec('info');
    else if (name === 'f5') { net.refresh(); flash = { text: 'refreshing from the node…', until: Date.now() + 1500 }; }
    else if (name === 'f6') classic();
    else if (name === 'f7') { focus = focus === 'log' ? 'term' : 'log'; logScroll = 0; if (W < 110 || H < 26) page = focus === 'log' ? 2 : 0; if (focus === 'log') zoom = false; }
    else if (name === 'f8') { if (W < 110 || H < 26) page = (page + 1) % 3; else zoom = !zoom; }
    else if (name === 'f10') quit();
    dirty = true;
  };
  const onKey = (s, k = {}) => {
    if (!alive) return;
    const name = k.name;
    term.blink = true;
    if (k.ctrl && name === 'c') {
      if (term.busy) { say([['  ^C detached: the request keeps going at the node; its result will still print here', S.t3]]); term.busy = null; dirty = true; return; }
      if (term.input) { term.input = ''; term.cur = 0; dirty = true; return; }
      if (Date.now() - quitArm < 2000) return quit();
      quitArm = Date.now(); flash = { text: 'press Ctrl+C again (or F10) to lock and exit', until: Date.now() + 2000 }; dirty = true; return;
    }
    if (/^f\d+$/.test(name ?? '')) return fkey(name);
    if (name === 'pageup') { term.scroll += Math.max(1, (H - 8) >> 1); dirty = true; return; }
    if (name === 'pagedown') { term.scroll = Math.max(0, term.scroll - Math.max(1, (H - 8) >> 1)); dirty = true; return; }
    if (focus === 'log') {
      if (name === 'up') logScroll++; else if (name === 'down') logScroll = Math.max(0, logScroll - 1); else if (name === 'escape' || name === 'return') { focus = 'term'; logScroll = 0; if (W < 110 || H < 26) page = 0; }
      dirty = true; return;
    }
    if (name === 'escape') { term.scroll = 0; if (W < 110 || H < 26) page = 0; dirty = true; return; }
    if (k.ctrl && name === 'l') { term.lines = []; term.scroll = 0; dirty = true; return; }
    if (term.busy) return;
    if (name === 'return' || name === 'enter') { const l = term.input; term.input = ''; term.cur = 0; term.hi = null; term.scroll = 0; exec(l); dirty = true; return; }
    if (name === 'tab') { complete(); dirty = true; return; }
    if (name === 'up' || name === 'down') {
      if (!hist.length) return;
      if (term.hi === null) { term.saved = term.input; term.hi = hist.length; }
      term.hi = Math.max(0, Math.min(hist.length, term.hi + (name === 'up' ? -1 : 1)));
      term.input = term.hi === hist.length ? term.saved : hist[term.hi]; term.cur = term.input.length; dirty = true; return;
    }
    if (name === 'left') term.cur = Math.max(0, term.cur - 1);
    else if (name === 'right') term.cur = Math.min(term.input.length, term.cur + 1);
    else if (name === 'home' || (k.ctrl && name === 'a')) term.cur = 0;
    else if (name === 'end' || (k.ctrl && name === 'e')) term.cur = term.input.length;
    else if (name === 'backspace') { if (term.cur) { term.input = term.input.slice(0, term.cur - 1) + term.input.slice(term.cur); term.cur--; } }
    else if (name === 'delete') term.input = term.input.slice(0, term.cur) + term.input.slice(term.cur + 1);
    else if (k.ctrl && name === 'u') { term.input = term.input.slice(term.cur); term.cur = 0; }
    else if (k.ctrl && name === 'w') { const b = term.input.slice(0, term.cur).replace(/\S+\s*$/, ''); term.input = b + term.input.slice(term.cur); term.cur = b.length; }
    else if (s && !k.ctrl && !k.meta && [...s].every((c) => c >= ' ' && c !== '\x7f')) { term.input = term.input.slice(0, term.cur) + s + term.input.slice(term.cur); term.cur += s.length; }
    term.hi = null; dirty = true;
  };

  // ───── screen on / off ─────
  const enter = () => {
    out.write('\x1b[?1049h\x1b[?25l\x1b[2J'); prev = [];
    emitKeypressEvents(inp); if (inp.isTTY) inp.setRawMode(true); inp.resume(); inp.on('keypress', onKey);
  };
  const leave = () => {
    inp.off('keypress', onKey);
    out.write('\x1b[0m\x1b[2J\x1b[?25h\x1b[?1049l');
  };
  async function classic() {
    alive = false; leave(); ctx.setSink(null);
    try { await ctx.classic(); } catch (e) { process.stdout.write(`  ✗ ${e.message}\n`); }
    ctx.setSink(sinkObj); alive = true; enter(); dirty = true; draw();
  }
  const sinkObj = {
    width: () => Math.max(30, (zoom || W < 110 || H < 26 ? W : W - Math.max(28, Math.min(38, Math.round(W * 0.2))) - Math.max(34, Math.min(46, Math.round(W * 0.24))) - 4) - 4),
    line: (s) => { for (const l of String(s).split('\n')) say(l); },
    spin: (s) => { term.spin = s; dirty = true; },
  };
  ctx.setSink(sinkObj);
  let done;
  const finished = new Promise((r) => { done = r; });
  function quit() {
    if (!alive && !done) return;
    alive = false; clearInterval(iv); clearInterval(bl); sys.stop(); net.stop(); leave(); ctx.setSink(null);
    if (inp.isTTY) inp.setRawMode(false); inp.pause(); done();
  }

  sys.start(); net.start(); net.onUpdate(() => { dirty = true; });
  enter();
  const onResize = () => { prev = []; out.write('\x1b[2J'); dirty = true; draw(); };
  out.on('resize', onResize);
  // 1 s: clock + system graphs; the cursor blinks at 2 Hz; the spinner needs 10 Hz only while a command runs
  const iv = setInterval(() => { if (alive && (dirty || term.busy || Date.now() % 1000 < 110)) draw(); }, 100);
  const bl = setInterval(() => { term.blink = !term.blink; dirty = true; }, 530);
  draw();
  await finished;
  out.off('resize', onResize);
}

// ───────────── full-screen menu (the wallet picker and the classic home use it) ─────────────
// opts: { title, version, items: [{ icon, label, desc?, note?, value }], start, hotkeys: { key: value },
//         side: () => [segs…] (lines right of the logo), left: () => sections, right: () => sections,
//         keys: [[key, label]…], every: ms, tick: async () => {} }
// A section: { title, tag?, tagSt?, lines: [[[text, styleName], …], …] }. Style names: t1 t1b t2 t3 ok bad.
// Returns the chosen item's value, a hotkey's value, or null (Esc / q).
async function menuScreen(o) {
  const out = process.stdout, inp = process.stdin;
  let sel = Math.max(0, Math.min(o.items.length - 1, o.start ?? 0)), prev = [], W = 0, H = 0, alive = true;
  const st = (n) => S[n] ?? S.t1;
  const draw = () => {
    let cw = out.columns || 100, ch = out.rows || 30;
    try { const sz = out.getWindowSize?.(); if (sz?.[0] > 0 && sz?.[1] > 0) [cw, ch] = sz; } catch { /* not a tty */ }
    if ((W && cw !== W) || (H && ch !== H)) { prev = []; out.write('\x1b[0m\x1b[2J'); }
    W = cw; H = ch;
    const g = new Grid(W, H); g.fill(0, 0, W, H, S.t1);
    // top bar
    g.segs(0, 0, [[' XCHAIN ', S.inv], [` ${o.title}`, S.t2], [o.version ? `  v${o.version}` : '', S.t3]]);
    const now = new Date();
    g.segs(W - 21, 0, [[now.toISOString().slice(0, 10) + ' ', S.t3], [now.toTimeString().slice(0, 8) + ' ', S.t1b]]);
    g.put(0, 1, '─'.repeat(W), S.faint);
    // logo + the lines beside it
    const keysY0 = H - 2, LS = o.left?.() ?? [], RS = o.right?.() ?? [];
    const showLogo = H >= 26 && W >= 64;
    const tall = (list) => list.reduce((n, x) => n + x.lines.length + 2, 0);
    const contentH = (showLogo ? 8 : 0) + 1 + Math.max(o.items.length, tall(LS), tall(RS));
    let y = 3 + Math.max(0, Math.floor((keysY0 - 5 - contentH) / 2.4)); // a little above the middle
    if (showLogo) {
      LOGO_ART.forEach((l, i) => { let x = 2; for (const p of l.match(/█+|[^█]+/g)) { g.put(x, y + i, p, p[0] === '█' ? S.t1b : S.t3); x += vis(p); } });
      const side = o.side?.() ?? [];
      side.forEach((segs, i) => { const w = segs.reduce((n, [t]) => n + vis(t), 0); if (i < 6 && W - 2 - w > 50) g.segs(W - 2 - w, y + i, segs.map(([t, s]) => [t, st(s)])); });
      y += 8;
    }
    const keysY = H - 2, statY = H - 1, bot = keysY - 2;
    g.put(0, keysY - 1, '─'.repeat(W), S.faint);
    // columns
    const wide = W >= 120, mid = W >= 92;
    const L = wide ? Math.max(30, Math.min(40, Math.round(W * 0.24))) : mid ? 30 : 0;
    const R = wide ? Math.max(32, Math.min(46, Math.round(W * 0.27))) : 0;
    const mx = L ? L + 3 : 1, mw = W - mx - (R ? R + 3 : 1);
    const sections = (list, x, w, y0) => {
      let r = y0;
      for (const s of list ?? []) {
        if (r + 2 > bot + 1) break;
        head(g, x, r++, w, s.title, s.tag ?? '', st(s.tagSt ?? 't3'));
        for (const l of s.lines) { if (r > bot) break; g.segs(x, r++, l.map(([t, n]) => [t, st(n)]), w); }
        r++;
      }
    };
    if (L) { g.clip = [1, 1 + L]; sections(LS, 1, L, y); }
    if (R) { g.clip = [W - R - 1, W - 1]; sections(RS, W - R - 1, R, y); }
    g.clip = [mx, mx + mw];
    // the menu
    head(g, mx, y, mw, o.menuTitle ?? 'MENU', `${sel + 1} / ${o.items.length}`);
    const lw = Math.min(mw - 12, Math.max(16, ...o.items.map((it) => vis(it.label))) + 2);
    const first = Math.max(0, Math.min(sel - Math.floor((bot - y - 1) / 2), o.items.length - (bot - y)));
    o.items.slice(first, first + (bot - y)).forEach((it, k) => {
      const j = first + k, r = y + 1 + k, on = j === sel;
      const n = j < 9 ? String(j + 1) : ' ';
      const rest = it.note ?? (mw - lw - 10 > 12 ? it.desc ?? '' : '');
      if (on) {
        g.fill(mx, r, mw, 1, S.inv);
        g.segs(mx, r, [[` ${n}  ${it.icon ?? ' '}  `, S.inv], [padR(it.label, lw), S.inv], [cut(rest, Math.max(0, mw - lw - 10)), S.inv]], mw - 2);
        g.put(mx + mw - 2, r, '▸', S.inv);
      } else g.segs(mx, r, [[` ${n}  `, S.t3], [`${it.icon ?? ' '}  `, S.t2], [padR(it.label, lw), S.t1], [cut(rest, Math.max(0, mw - lw - 10)), S.t3]], mw);
    });
    // with no side columns, the sections go under the menu
    if (!L && !R) { g.clip = [1, W - 1]; sections([...LS, ...RS], 1, W - 2, y + 2 + Math.min(o.items.length, bot - y)); }
    g.clip = null;
    // keys + status
    let kx = 1;
    for (const [k, l] of o.keys ?? [['↑↓', 'MOVE'], ['1-9', 'JUMP'], ['⏎', 'OPEN'], ['Q', 'BACK']]) { if (kx + vis(k) + vis(l) + 4 > W - 1) break; kx += g.segs(kx, keysY, [[` ${k} `, S.invDim], [` ${l}`, S.t2]]) + 2; }
    const it = o.items[sel];
    g.segs(0, statY, [[' ', S.t3], [it.label.toUpperCase(), S.t1b], ['  ·  ', S.t3], [it.desc ?? it.note ?? '', S.t2]], W);
    const rows = []; for (let r = 0; r < H; r++) rows.push(g.row(r));
    let buf = '\x1b[?25l';
    for (let r = 0; r < H; r++) if (rows[r] !== prev[r]) buf += `\x1b[${r + 1};1H${rows[r]}`;
    if (buf.length > 6) out.write(buf);
    prev = rows;
  };
  emitKeypressEvents(inp);
  out.write('\x1b[?1049h\x1b[?25l\x1b[2J');
  if (inp.isTTY) inp.setRawMode(true);
  inp.resume();
  let finish;
  const result = new Promise((r) => { finish = r; });
  const end = (v) => { if (!alive) return; alive = false; finish(v); };
  const onKey = (s, k = {}) => {
    if (k.ctrl && k.name === 'c') { end('__ctrl_c'); return; }
    const n = o.items.length;
    if (k.name === 'up' || k.name === 'k') sel = (sel - 1 + n) % n;
    else if (k.name === 'down' || k.name === 'j' || k.name === 'tab') sel = (sel + 1) % n;
    else if (k.name === 'home') sel = 0;
    else if (k.name === 'end') sel = n - 1;
    else if (k.name === 'return' || k.name === 'enter') return end(o.items[sel].value);
    else if (k.name === 'escape' || k.name === 'q' || k.name === 'backspace') return end(null);
    else if (o.hotkeys && k.name in o.hotkeys) return end(o.hotkeys[k.name]);
    else { const d = Number(s); if (d >= 1 && d <= Math.min(9, n)) return end(o.items[d - 1].value); }
    draw();
  };
  inp.on('keypress', onKey);
  const iv = setInterval(draw, 1000);
  const tk = o.tick ? setInterval(async () => { try { await o.tick(); } catch { /* keep the last data */ } draw(); }, o.every ?? 10_000) : null;
  draw();
  const v = await result;
  clearInterval(iv); if (tk) clearInterval(tk);
  inp.off('keypress', onKey);
  if (inp.isTTY) inp.setRawMode(false);
  inp.pause();
  out.write('\x1b[0m\x1b[2J\x1b[?25h\x1b[?1049l');
  if (v === '__ctrl_c') process.exit(0);
  return v;
}

return { commandCenter, menuScreen };
})();

const __cc_cmds = (() => {
// xchain console · every chain feature as a command (stake, vote, deals, offers, tokens, launchpad, guardians,
// profile, invoices, fair random, explorer). app/xchain.mjs owns the basics (balance, send, split, msg…) and
// hands anything else to run() here. --json on any command prints the raw answer (for scripts and bots).

const { readFileSync, writeFileSync } = __node_fs;
const { formatXPC, parseXPC, makeInvoice, parseInvoice, makeSecret, makeSwapSecret, sha256Hex } = __xchain;
const { addressOf } = __xcrypto;
const { parseRequest, requestProblem, describeNeeds, checkNeeds, deliverProof } = __login;

const HELP2 = [
  ['', 'STAKE & VALIDATORS'],
  ['validators', 'who seals blocks now, weights, commission, the next set'],
  ['stake <validator> <xpc> | stake list', 'lock XPC on a validator (still yours) · your stake'],
  ['unstake <xpc> [--from <validator>]', 'unlock; it matures for the unbonding time'],
  ['', 'GOVERNANCE'],
  ['gov list | gov show <id> | gov params', 'proposals, tallies, what can be changed'],
  ['gov propose "<title>" [--set capPct=30,epochMs=6h] [--version 4]', 'propose a change (needs stake)'],
  ['gov vote <id> yes|no|abstain', 'vote with your stake (the last vote counts)'],
  ['', 'DEALS (ESCROW)'],
  ['deal open <seller> <xpc> [--arbiter @a] [--time 7d] [--quiet 3d] [--memo "…"]', 'pay into a held deal'],
  ['deal ship|dispute <id> [note] · deal release|refund|claim <id>', 'move a deal on'],
  ['deal list | deal show <id>', 'your deals'],
  ['', 'HASH LOCKS (ATOMIC SWAPS) · protocol 4'],
  ['htlc lock <to> <xpc> [--hash <sha256>] [--time 24h] [--memo "…"]', 'lock XPC under a hash; no --hash makes a secret for you'],
  ['htlc unlock <id> <secret> | htlc show <id> | htlc list', 'take it with the secret · back to you after the time'],
  ['htlc hash <secret>', 'SHA-256 of a secret (the same as on BTC / ETH)'],
  ['', 'SUBSCRIPTIONS & SCHEDULED PAYMENTS · protocol 4'],
  ['sub new <to> <xpc> --every 30d [--times 12] [--memo "…"]', 'let <to> take <xpc> once each period'],
  ['sub collect <id> | sub cancel <id> | sub list | sub show <id>', 'recipient takes the period · either side ends it'],
  ['later <to> <xpc> --in 3d | --at 2027-01-01T10:00 [--memo "…"]', 'XPC leave now, arrive at that time'],
  ['later list | later recall <id>', 'your scheduled payments · call one back in time'],
  ['', 'VAULTS (MULTISIG) · protocol 4'],
  ['vault new "<name>" --members @a,@b [--threshold 2]', 'a shared account: M of N members must approve'],
  ['vault deposit <id> <xpc> | vault spend <id> <to> <xpc> [--memo "…"]', 'put XPC in · propose a payment'],
  ['vault approve <payment> | vault revoke <payment> | vault list | vault show <id>', 'sign, withdraw, look'],
  ['', 'OFFERS (P2P SWAP)'],
  ['offer new <give> <amount> <want> <amount> [--to @x] [--days 7]', 'asset = XPC or a token id'],
  ['offer list [--asset <id>] [--mine] | offer show|take|cancel <id>', 'the order book'],
  ['', 'TOKENS & LAUNCHPAD'],
  ['token list | token all | token info <id>', 'your tokens · every token · one token'],
  ['token create <SYM> "<name>" --supply N [--decimals 0-8] [--max N] [--mintable]', 'issue a token (refundable deposit)'],
  ['token send <id> <to> <n> | mint <id> <to> <n> | burn <id> <n> | freeze <id> | retire <id>', 'manage a token'],
  ['launch list | launch show <id> | launch quote <id> buy|sell|swap <n> [--give XPC|token]', 'tokens on bonding curves'],
  ['launch new <pad> <SYM> "<name>" [--about "…"] [--buy xpc]', 'launch on a launchpad (@owner or pad id)'],
  ['launch buy <id> <xpc> | sell <id> <n> | swap <id> XPC|token <n> [--slip 2]', 'trade (default slippage 2 %)'],
  ['pad show [who] | pad open [--fee 1] [--author 30] | pad close', 'your own launchpad'],
  ['', 'SAFETY'],
  ['guard show [who] | guard set --guardians @a,@b [--threshold 2] [--limit 100|none] | guard off', 'guardians and a daily limit'],
  ['recover start <account> <new-address> <file> | recover sign <file> | recover send <file> | recover cancel', 'recovery by guardians'],
  ['', 'PROFILE, PAYMENTS, RANDOM'],
  ['profile [who] | profile set [--name "…"] [--bio "…"] [--commission 10]', 'public profile'],
  ['invoice new <xpc> [--memo "…"] [--label "…"] [--expires 1h] | invoice pay <link>', 'payment links (signed)'],
  ['rand commit [--note "…"] | rand reveal <id> <secret> | rand show <id>', 'provably fair random numbers'],
  ['', 'SIGN IN WITH XCHAIN'],
  ['login <code or link>', 'sign in to a site with this account (the site shows the code)'],
  ['', 'EXPLORER'],
  ['account <who> | tx <id> | seal <n> | recent | stats | watch [seconds]', 'look at anything on the chain'],
];
const CMDS2 = ['validators', 'stake', 'unstake', 'gov', 'deal', 'htlc', 'vault', 'sub', 'later', 'offer', 'launch', 'pad', 'guard', 'recover', 'profile', 'invoice', 'rand', 'login', 'account', 'tx', 'seal', 'recent', 'stats', 'watch'];
const SUB2 = {
  stake: ['list'], gov: ['list', 'show', 'params', 'propose', 'vote'], deal: ['open', 'ship', 'dispute', 'release', 'refund', 'claim', 'list', 'show'],
  htlc: ['lock', 'unlock', 'show', 'list', 'hash'], vault: ['new', 'deposit', 'spend', 'approve', 'revoke', 'list', 'show'], sub: ['new', 'collect', 'cancel', 'list', 'show'], later: ['list', 'recall'],
  offer: ['new', 'list', 'show', 'take', 'cancel'], token: ['list', 'all', 'info', 'create', 'send', 'mint', 'burn', 'freeze', 'retire'],
  launch: ['list', 'show', 'quote', 'new', 'buy', 'sell', 'swap'], pad: ['show', 'open', 'close'], guard: ['show', 'set', 'off'],
  recover: ['start', 'sign', 'send', 'cancel'], profile: ['set'], invoice: ['new', 'pay'], rand: ['commit', 'reveal', 'show'],
};
// commands that only read: they work without opening a wallet (xchain validators, xchain tx <id> …)
function isReadOnly(cmd, rest, o = {}) {
  const sub = rest[0];
  if (['validators', 'account', 'tx', 'seal', 'recent', 'stats', 'watch'].includes(cmd)) return true;
  if (cmd === 'gov') return !sub || ['list', 'show', 'params'].includes(sub);
  if (cmd === 'offer') return sub === 'show' || ((!sub || sub === 'list') && !o.mine);
  if (cmd === 'token') return sub === 'all' || sub === 'info';
  if (cmd === 'launch') return !sub || ['list', 'show', 'quote'].includes(sub);
  if (cmd === 'pad' || cmd === 'guard') return (!sub || sub === 'show') && Boolean(rest[1]);
  if (cmd === 'profile') return Boolean(sub) && sub !== 'set';
  if (cmd === 'rand') return sub === 'show';
  const fullId = /^[0-9a-f]{96}$/.test(rest[1] ?? '');
  if (cmd === 'htlc') return (sub === 'show' && fullId) || sub === 'hash';
  if (cmd === 'vault' || cmd === 'sub') return sub === 'show' && fullId;
  return false;
}

const SEC = 1e3;
const xpc = (u) => formatXPC(u, { ticker: false });
const evt = (x, shortA) => `${(x.kind ?? '').padEnd(9)} ${x.amount != null ? (formatXPC(x.amount, { ticker: false }) + ' XPC').padStart(16) : ''.padStart(16)}  ${x.fromNick ? '@' + x.fromNick : shortA(x.from)}${x.to && x.to !== x.from ? ` → ${x.toNick ? '@' + x.toNick : shortA(x.to)}` : ''}${x.memo ? ` · ${x.memo}` : ''}`;
const day = (t) => (t ? new Date(t).toISOString().slice(0, 16).replace('T', ' ') : '—');

function extraCommands(c) {
  // c: { chain(), acct(), out, K, work, sealed, pad, padL, parseDur, fmtDur, shortA, json }
  const { out, K, pad, padL, shortA } = c;
  const need = (v, what) => { if (v === undefined || v === null || v === '' || v === true) throw new Error(`missing ${what} — see help`); return v; };
  const toUnits = (s) => { let u; try { u = parseXPC(String(s).replace(/xpc$/i, '').trim()); } catch { u = null; } if (!u || u < 1) throw new Error(`«${s}» is not an XPC amount`); return u; };
  const show = (o, fn) => { if (c.json()) out(JSON.stringify(o, null, 1)); else fn(o); };
  const nm = (nick, a) => (nick ? '@' + nick : shortA(a));
  const act = async (label, fn) => { const r = await c.work(label, fn); if (c.json()) out(JSON.stringify(r)); return r; };
  const done = async (label, fn, after) => { const r = await act(label, fn); if (!c.json()) { out(`  id ${r.id}`); await c.sealed(r.id); } if (after && !c.json()) after(r); return r; };
  const kv = (rows) => { const w = Math.max(...rows.filter(Boolean).map(([k]) => k.length)); for (const r of rows) if (r) out(`  ${K.soft(pad(r[0], w))}  ${r[1]}`); };
  const dur = (s, what, min, max) => { const ms = c.parseDur(s); if (ms === null || ms < min || ms > max) throw new Error(`${what}: from ${c.fmtDur(min)} to ${c.fmtDur(max)} (30m, 6h, 7d)`); return ms; };
  // an id the user shortened: find the full one among candidates
  const full = (id, ids, what) => { const s = String(need(id, `<${what} id>`)).toLowerCase(); const hit = ids.filter((x) => x.startsWith(s)); if (hit.length === 1) return hit[0]; if (hit.length > 1) throw new Error(`«${s}» fits ${hit.length} ${what}s — give more characters`); return s; };
  // token amounts: «1.5» with the token's decimals → integer units
  const decimalsOf = async (id) => (await c.chain().tokenInfo(id)).decimals ?? 0;
  const tokUnits = (s, d) => { const m = String(s).trim().match(/^(\d+)(?:\.(\d+))?$/); if (!m || (m[2] ?? '').length > d) throw new Error(`«${s}»: a number with up to ${d} decimals`); const v = Number(m[1] + (m[2] ?? '').padEnd(d, '0')); if (!Number.isSafeInteger(v) || v < 1) throw new Error(`«${s}»: too big or zero`); return v; };
  const tokFmt = (v, d) => (d ? (v / 10 ** d).toLocaleString('en-US', { maximumFractionDigits: d }) : v.toLocaleString('en-US'));
  const assetAmount = async (asset, s) => (asset === 'XPC' ? toUnits(s) : tokUnits(s, await decimalsOf(asset)));
  const assetFmt = async (asset, v) => (asset === 'XPC' ? `${xpc(v)} XPC` : `${tokFmt(v, await decimalsOf(asset).catch(() => 0))} ${(await c.chain().tokenInfo(asset).catch(() => null))?.symbol ?? asset.slice(0, 8)}`);
  const asset = (s) => { const a = String(need(s, '<asset>')); if (/^xpc$/i.test(a)) return 'XPC'; if (/^[0-9a-f]{16}$/.test(a)) return a; throw new Error(`«${a}»: XPC or a 16-character token id (token all)`); };
  const findToken = async (s) => { const a = String(need(s, '<token id or symbol>')); if (/^[0-9a-f]{16}$/.test(a)) return a; const t = (await c.chain().tokens()).filter((x) => x.symbol === a.toUpperCase()); if (t.length === 1) return t[0].id; throw new Error(t.length ? `${a} is on several launchpads — use the id` : `no token ${a}`); };

  async function stakeCmds(cmd, rest, o) {
    const ch = c.chain();
    if (cmd === 'validators') {
      return show(await ch.validators(), (v) => {
        const total = v.set.reduce((n, x) => n + x.weight, 0) || 1;
        out(`  epoch ${v.epoch} · next in ${c.fmtDur(v.epochLeftMs)} · min stake ${xpc(v.minStake)} XPC · unbonding ${v.rules.unbond} · slash ${v.rules.slashPct}%`);
        for (const x of v.set) out(`  ${K.acc(pad(x.name, 26))} ${padL(xpc(x.weight), 16)} XPC ${padL((100 * x.weight / total).toFixed(1) + '%', 7)}  commission ${x.commission ?? '—'}%  missed ${x.misses}/${x.turns}`);
        const next = v.preview.map((x) => x.name).join(', ');
        if (next) out(K.soft(`  next epoch: ${next}`));
        if (v.jailed?.length) out(K.soft(`  jailed: ${v.jailed.map((j) => `${j.name} until ${day(j.until)}`).join(', ')}`));
      });
    }
    if (cmd === 'stake' && rest[0] === 'list') {
      const raw = (await ch.account(c.acct().address)).raw;
      const v = await ch.validators();
      const names = new Map([...(v.set ?? []), ...(v.keys ?? [])].filter((k) => k?.pub).map((k) => [k.pub, k.name]));
      const by = new Map(); let maturing = 0;
      for (const u of raw.unspent ?? []) { const n = u.ranges.reduce((s, [a, b]) => s + b - a + 1, 0); if (u.lock) by.set(u.lock, (by.get(u.lock) ?? 0) + n); else if (u.maturing) maturing += n; }
      const rows = [...by].map(([pub, n]) => ({ validator: names.get(pub) ?? addressOf(pub), units: n }));
      return show({ staked: rows, maturing }, () => {
        if (!rows.length) out(K.soft('  nothing staked'));
        for (const r of rows) out(`  ${pad(r.validator, 20)} ${padL(xpc(r.units), 14)} XPC`);
        if (maturing) out(K.soft(`  unlocking (maturing): ${xpc(maturing)} XPC`));
      });
    }
    if (cmd === 'stake') {
      const v = need(rest[0], '<validator>'), u = toUnits(need(rest[1], '<xpc>'));
      return done(`stake ${xpc(u)} on ${v}`, (p) => ch.stake(c.acct(), v, u, { onProgress: p }), () => out(K.soft('  counts from the next epoch')));
    }
    if (cmd === 'unstake') {
      const u = toUnits(need(rest[0], '<xpc>'));
      const v = await ch.validators();
      return done(`unstake ${xpc(u)}`, (p) => ch.unstake(c.acct(), u, { validator: typeof o.from === 'string' ? o.from : null, onProgress: p }), () => out(K.soft(`  sendable after ${v.rules.unbond} of unbonding`)));
    }
  }

  async function govCmds(rest, o) {
    const ch = c.chain(), sub = rest[0] ?? 'list';
    const g = await ch.gov();
    const pid = () => full(rest[1], g.proposals.map((p) => p.z), 'proposal');
    if (sub === 'list') return show(g, () => {
      out(`  protocol ${g.protocol} · network version ${g.netVersion}${g.outdated ? K.yellow(' · this node is OUTDATED') : ''} · quorum ${g.rules.quorumPct}% · pass > ${g.rules.passFrac[0]}/${g.rules.passFrac[1]}`);
      if (!g.proposals.length) out(K.soft('  no proposals'));
      for (const p of g.proposals) out(`  ${pad(p.status.toUpperCase(), 10)} ${pad(p.title, 36)} ${K.soft(`yes ${xpc(p.tally.yes)} · no ${xpc(p.tally.no)} · ${p.leftMs ? `ends in ${c.fmtDur(p.leftMs)}` : `ended ${day(p.endsAt)}`}`)}  ${p.z.slice(0, 12)}`);
    });
    if (sub === 'show') { const id = pid(); const p = g.proposals.find((x) => x.z === id); if (!p) throw new Error('no such proposal'); return show(p, () => kv([
      ['title', p.title], ['by', p.by], ['status', p.status], ['changes', Object.entries(p.changes).map(([k, v]) => `${k} = ${v}`).join(', ') || '—'], ['version', p.version ?? '—'],
      ['tally', `yes ${xpc(p.tally.yes)} · no ${xpc(p.tally.no)} · abstain ${xpc(p.tally.abstain)} of ${xpc(p.tally.total)} staked${p.tally.quorum ? ' · quorum reached' : ''}`],
      ['ends', day(p.endsAt)], p.activateAt ? ['activates', day(p.activateAt)] : null, ['votes', String(p.votes.length)], ['id', p.z]])); }
    if (sub === 'params') { const r = await fetchRules(); return show(r, () => { for (const [k, v] of Object.entries(r.rules)) if (typeof v !== 'object') out(`  ${pad(k, 22)} ${v}`); }); }
    if (sub === 'propose') {
      const title = need(rest[1], '"<title>"'); const changes = {};
      if (typeof o.set === 'string') for (const kvp of o.set.split(',')) { const [k, v] = kvp.split('='); if (!k || v === undefined) throw new Error('--set name=value,name=value'); const ms = /[smhd]$/i.test(v) ? c.parseDur(v) : null; changes[k.trim()] = ms ?? (v === 'null' ? null : Number(v)); if (Number.isNaN(changes[k.trim()])) throw new Error(`${k}: a number or a time (6h)`); }
      const version = o.version ? Number(o.version) : null;
      return done('propose', (p) => ch.propose(c.acct(), { title, changes, version }, { onProgress: p }), () => out(K.soft(`  voting lasts ${c.fmtDur(g.rules.voteMs)}`)));
    }
    if (sub === 'vote') { const id = pid(); const choice = need(rest[2], 'yes|no|abstain'); return done(`vote ${choice}`, (p) => ch.vote(c.acct(), id, choice, { onProgress: p })); }
    throw new Error('gov list | show | params | propose | vote');
  }
  const fetchRules = async () => { const s = await c.chain().validators(); return { rules: { ...s.rules } }; };

  async function dealCmds(rest, o) {
    const ch = c.chain(), sub = rest[0] ?? 'list';
    const mine = async () => (c.acct() ? (await ch.escrowsOf(c.acct().address)).filter((e) => !e.type) : []);
    const did = async () => full(rest[1], (await mine()).map((e) => e.id), 'deal');
    const row = (e) => `  ${pad(String(e.status).toUpperCase(), 10)} ${pad(e.role ?? '', 8)} ${padL(xpc(e.amount), 12)} XPC  ${pad(nm(null, e.payer) + ' → ' + (e.toName ?? shortA(e.to)), 34)} ${K.soft(e.memo ?? '')} ${e.id.slice(0, 12)}`;
    if (sub === 'list') return show(await mine(), (l) => { if (!l.length) out(K.soft('  no deals')); for (const e of l) out(row(e)); });
    if (sub === 'show') { const e = await ch.escrowInfo(await did()); return show(e, () => kv([['status', e.status], ['amount', `${xpc(e.amount)} XPC`], ['buyer', e.payerName ?? e.payer], ['seller', e.toName ?? e.to], ['arbiter', e.arbiterName ?? e.arbiter ?? '—'],
      ['deadline', day(e.until) + (e.late ? K.yellow(' (passed)') : '')], ['memo', e.memo ?? '—'], e.note ? ['note', e.note] : null, ['id', e.id]])); }
    if (sub === 'open') {
      const to = await ch.resolve(need(rest[1], '<seller>')), amount = toUnits(need(rest[2], '<xpc>'));
      const arbiter = typeof o.arbiter === 'string' ? await ch.resolve(o.arbiter) : null;
      const until = Date.now() + dur(o.time ?? '7d', '--time', 3600 * SEC, 365 * 864e5);
      const quiet = o.quiet ? dur(o.quiet, '--quiet', 3600 * SEC, 90 * 864e5) : null;
      return done(`open a deal for ${xpc(amount)}`, (p) => ch.escrow(c.acct(), 'open', { to, arbiter, amount, until, memo: typeof o.memo === 'string' ? o.memo : null, quiet }, { onProgress: p }), () => out(K.soft('  the seller gets it when you run: deal release <id>')));
    }
    if (['ship', 'dispute'].includes(sub)) { const id = await did(); const note = rest.slice(2).join(' ') || null; return done(sub, (p) => ch.escrow(c.acct(), sub, { id, note }, { onProgress: p })); }
    if (['release', 'refund', 'claim'].includes(sub)) { const id = await did(); return done(sub, (p) => ch.escrow(c.acct(), sub, { id }, { onProgress: p })); }
    throw new Error('deal open | ship | dispute | release | refund | claim | list | show');
  }

  async function htlcCmds(rest, o) {
    const ch = c.chain(), sub = rest[0] ?? 'list';
    const mine = async () => (c.acct() ? (await ch.escrowsOf(c.acct().address)).filter((e) => e.type === 'htlc') : []);
    const lid = async () => full(rest[1], (await mine()).map((e) => e.id), 'lock');
    const row = (e) => `  ${pad(String(e.status).toUpperCase(), 9)} ${padL(xpc(e.amount), 12)} XPC  ${pad(nm(null, e.payer) + ' → ' + (e.toName ?? shortA(e.to)), 34)} until ${day(e.until)}  ${e.id.slice(0, 12)}`;
    if (sub === 'hash') return out(await sha256Hex(need(rest[1], '<secret hex>')));
    if (sub === 'list') return show(await mine(), (l) => { if (!l.length) out(K.soft('  no hash locks')); for (const e of l) out(row(e)); });
    if (sub === 'show') { const e = await ch.lockInfo(await lid()); return show(e, () => kv([['status', e.status], ['amount', `${xpc(e.amount)} XPC`], ['from', e.payerName ?? e.payer], ['to', e.toName ?? e.to], ['hash (SHA-256)', e.hash], ['until', day(e.until)], ['memo', e.memo || '—'], e.secret ? ['secret', e.secret] : null, ['id', e.id]])); }
    if (sub === 'lock') {
      const to = need(rest[1], '<to>'), amount = toUnits(need(rest[2], '<xpc>'));
      let secret = null, h = typeof o.hash === 'string' ? o.hash.toLowerCase() : null;
      if (h && !/^[0-9a-f]{64}$/.test(h)) throw new Error('--hash: SHA-256, 64 hex characters');
      if (!h) ({ secret, hash: h } = await makeSwapSecret());
      const until = Date.now() + dur(o.time ?? '24h', '--time', 120 * SEC, 30 * 864e5);
      return done(`lock ${xpc(amount)} XPC`, (p) => ch.lock(c.acct(), { to, amount, hash: h, until, memo: typeof o.memo === 'string' ? o.memo : '' }, { onProgress: p }), () => {
        out(`  hash   ${h}`);
        if (secret) out(`  ${K.b('secret')} ${secret}\n${K.soft('  keep it: whoever has it takes the XPC. Unused, they return to you after the time.')}`);
      });
    }
    if (sub === 'unlock') { const id = await lid(); const secret = String(need(rest[2], '<secret>')).toLowerCase(); return done('unlock', (p) => ch.unlock(c.acct(), id, secret, { onProgress: p })); }
    throw new Error('htlc lock | unlock | show | list | hash');
  }

  async function vaultCmds(rest, o) {
    const ch = c.chain(), sub = rest[0] ?? 'list';
    const mine = async () => (c.acct() ? await ch.escrowsOf(c.acct().address) : []);
    const vid = async () => full(rest[1], (await mine()).filter((e) => e.type === 'vault').map((e) => e.id), 'vault');
    const pid = async () => full(rest[1], (await mine()).filter((e) => e.type === 'vspend').map((e) => e.id), 'payment');
    if (sub === 'list') return show((await mine()).filter((e) => e.type === 'vault'), (l) => { if (!l.length) out(K.soft('  no vaults')); for (const v of l) out(`  ${pad(v.name, 24)} ${padL(xpc(v.balance), 14)} XPC  ${v.threshold} of ${v.members.length}  ${v.id.slice(0, 12)}`); });
    if (sub === 'show') {
      const v = await ch.lockInfo(await vid());
      return show(v, () => {
        kv([['vault', v.name], ['balance', `${xpc(v.balance)} XPC (paid out ${xpc(v.paid)})`], ['rule', `${v.threshold} of ${v.members.length} approvals`], ['members', v.memberNames.join(', ')], ['id', v.id]]);
        for (const p of v.spends ?? []) out(`  ${pad((p.expired ? 'EXPIRED' : p.status).toUpperCase(), 8)} ${padL(xpc(p.amount), 12)} XPC → ${pad(p.toName ?? shortA(p.to), 18)} ${p.approvals.length}/${v.threshold} ${p.approvalNames.join(', ')}${p.memo ? K.soft(` · ${p.memo}`) : ''}  ${p.id.slice(0, 12)}`);
      });
    }
    if (sub === 'new') {
      const name = need(rest[1], '"<name>"'); const members = String(need(o.members, '--members @a,@b')).split(',').map((x) => x.trim()).filter(Boolean);
      const n = new Set([...members, c.acct().address]).size; const threshold = Number(o.threshold ?? Math.min(2, n));
      return done(`create vault «${name}»`, (p) => ch.createVault(c.acct(), { name, members, threshold }, { onProgress: p }), (r) => out(K.soft(`  ${threshold} of ${n} · deposit: vault deposit ${r.id.slice(0, 12)} <xpc>`)));
    }
    if (sub === 'deposit') { const id = await vid(); const amount = toUnits(need(rest[2], '<xpc>')); return done(`deposit ${xpc(amount)} XPC`, (p) => ch.deposit(c.acct(), id, amount, { onProgress: p })); }
    if (sub === 'spend') { const id = await vid(); const to = need(rest[2], '<to>'), amount = toUnits(need(rest[3], '<xpc>')); return done(`propose ${xpc(amount)} XPC → ${to}`, (p) => ch.proposeSpend(c.acct(), id, { to, amount, memo: typeof o.memo === 'string' ? o.memo : '' }, { onProgress: p }), () => out(K.soft('  other members: vault approve <payment id>'))); }
    if (sub === 'approve') { const id = await pid(); return done('approve', (p) => ch.approveSpend(c.acct(), id, { onProgress: p })); }
    if (sub === 'revoke') { const id = await pid(); return done('withdraw the payment', (p) => ch.revokeSpend(c.acct(), id, { onProgress: p })); }
    throw new Error('vault new | deposit | spend | approve | revoke | list | show');
  }

  async function subCmds(rest, o) {
    const ch = c.chain(), sub = rest[0] ?? 'list';
    const mine = async () => (c.acct() ? (await ch.escrowsOf(c.acct().address)).filter((e) => e.type === 'sub') : []);
    const sid = async () => full(rest[1], (await mine()).map((e) => e.id), 'subscription');
    const row = (e) => `  ${pad(String(e.status).toUpperCase(), 10)} ${padL(xpc(e.amount), 10)} XPC / ${pad(c.fmtDur(e.period), 7)} ${pad(nm(null, e.payer) + ' → ' + (e.toName ?? shortA(e.to)), 32)} ${e.paid}${e.count ? '/' + e.count : ''} paid${e.status === 'open' ? ` · next ${day(e.next)}` : ''}  ${e.id.slice(0, 12)}`;
    if (sub === 'list') return show(await mine(), (l) => { if (!l.length) out(K.soft('  no subscriptions')); for (const e of l) out(row(e)); });
    if (sub === 'show') { const e = await ch.lockInfo(await sid()); return show(e, () => kv([['status', e.status], ['amount', `${xpc(e.amount)} XPC every ${c.fmtDur(e.period)}`], ['payer', e.payerName ?? e.payer], ['recipient', e.toName ?? e.to], ['paid', `${e.paid}${e.count ? ' of ' + e.count : ''} · ${xpc(e.total)} XPC in all`], e.status === 'open' ? ['next', day(e.next)] : null, ['memo', e.memo || '—'], ['id', e.id]])); }
    if (sub === 'new') {
      const to = need(rest[1], '<to>'), amount = toUnits(need(rest[2], '<xpc>'));
      const period = dur(need(o.every, '--every 30d'), '--every', 60 * SEC, 366 * 864e5);
      const count = o.times ? Number(o.times) : null; if (count !== null && !(Number.isSafeInteger(count) && count >= 1 && count <= 1000)) throw new Error('--times 1–1000');
      return done(`subscribe ${xpc(amount)} XPC every ${c.fmtDur(period)}`, (p) => ch.subscribe(c.acct(), { to, amount, period, count, memo: typeof o.memo === 'string' ? o.memo : '' }, { onProgress: p }), () => out(K.soft('  the recipient takes each period with: sub collect <id> · you end it with: sub cancel <id>')));
    }
    if (sub === 'collect') { const id = await sid(); return done('collect this period', (p) => ch.collect(c.acct(), id, { onProgress: p })); }
    if (sub === 'cancel') { const id = await sid(); return done('end the subscription', (p) => ch.unsubscribe(c.acct(), id, { onProgress: p })); }
    throw new Error('sub new | collect | cancel | list | show');
  }

  async function laterCmds(rest, o) {
    const ch = c.chain();
    const mine = async () => (c.acct() ? (await ch.escrowsOf(c.acct().address)).filter((e) => e.type === 'later') : []);
    if (!rest[0] || rest[0] === 'list') return show(await mine(), (l) => { if (!l.length) out(K.soft('  no scheduled payments')); for (const e of l) out(`  ${pad(String(e.status).toUpperCase(), 9)} ${padL(xpc(e.amount), 12)} XPC  ${pad(nm(null, e.payer) + ' → ' + (e.toName ?? shortA(e.to)), 32)} at ${day(e.at)}${e.memo ? K.soft(' · ' + e.memo) : ''}  ${e.id.slice(0, 12)}`); });
    if (rest[0] === 'recall') { const id = full(rest[1], (await mine()).map((e) => e.id), 'payment'); return done('call the payment back', (p) => ch.recall(c.acct(), id, { onProgress: p })); }
    const to = need(rest[0], '<to>'), amount = toUnits(need(rest[1], '<xpc>'));
    let at;
    if (o.in) at = Date.now() + dur(o.in, '--in', 120 * SEC, 366 * 864e5);
    else { at = Date.parse(need(o.at, '--in 3d or --at 2027-01-01T10:00')); if (!Number.isFinite(at) || at < Date.now() + 120e3) throw new Error('--at: a time at least 2 minutes ahead (2027-01-01T10:00)'); }
    return done(`schedule ${xpc(amount)} XPC for ${day(at)}`, (p) => ch.payLater(c.acct(), { to, amount, at, memo: typeof o.memo === 'string' ? o.memo : '' }, { onProgress: p }), () => out(K.soft('  arrives automatically · until then: later recall <id>')));
  }

  async function offerCmds(rest, o) {
    const ch = c.chain(), sub = rest[0] ?? 'list';
    const oid = async () => full(rest[1], (await ch.offers({ status: 'all', limit: 500 })).map((x) => x.id), 'offer');
    const line = async (x) => `  ${pad(String(x.status).toUpperCase(), 9)} ${pad(await assetFmt(x.give, x.giveAmount), 22)} → ${pad(await assetFmt(x.want, x.wantAmount), 22)} ${pad(nm(x.makerNick, x.maker), 16)} ${K.soft(x.to ? 'private' : '')} ${x.id.slice(0, 12)}`;
    if (sub === 'list') {
      const l = await ch.offers({ status: o.all ? 'all' : 'open', asset: typeof o.asset === 'string' ? asset(o.asset) : null, who: o.mine ? c.acct()?.address ?? null : null });
      if (c.json()) return out(JSON.stringify(l, null, 1));
      if (!l.length) out(K.soft('  no open offers'));
      for (const x of l) out(await line(x));
      return;
    }
    if (sub === 'show') { const x = await ch.offerInfo(await oid()); if (c.json()) return out(JSON.stringify(x, null, 1)); out(await line(x)); return kv([['until', day(x.until)], ['id', x.id]]); }
    if (sub === 'new') {
      const give = asset(rest[1]), giveAmount = await assetAmount(give, need(rest[2], '<give amount>')), want = asset(rest[3]), wantAmount = await assetAmount(want, need(rest[4], '<want amount>'));
      const days = Number(o.days ?? 7); if (!(days >= 1 && days <= 90)) throw new Error('--days 1–90');
      const to = typeof o.to === 'string' ? await ch.resolve(o.to) : null;
      return done('place the offer', (p) => ch.offer(c.acct(), { give, giveAmount, want, wantAmount, to, days }, { onProgress: p }), () => out(K.soft('  what you give is held until it is taken or cancelled')));
    }
    if (sub === 'take') { const id = await oid(); return done('take the offer', (p) => ch.takeOffer(c.acct(), id, { onProgress: p })); }
    if (sub === 'cancel') { const id = await oid(); return done('cancel the offer', (p) => ch.cancelOffer(c.acct(), id, { onProgress: p })); }
    throw new Error('offer new | list | show | take | cancel');
  }

  async function tokenCmds(rest, o) {
    const ch = c.chain(), sub = rest[0] ?? 'list';
    if (sub === 'list') return show(await ch.tokensOf(c.acct().address), (l) => { if (!l.length) out(K.soft('  no tokens')); for (const t of l) out(`  ${pad(t.label ?? t.symbol, 14)} ${padL(tokFmt(t.amount, t.decimals ?? 0), 20)}  ${K.soft(t.name)}  ${t.id}`); });
    if (sub === 'all') return show(await ch.tokens(), (l) => { for (const t of l) out(`  ${pad(t.label ?? t.symbol, 14)} ${pad(t.name, 28)} supply ${padL(tokFmt(t.supply, t.decimals ?? 0), 18)}  ${t.id}`); });
    if (sub === 'info') { const t = await ch.tokenInfo(await findToken(rest[1])); return show(t, () => kv([['token', `${t.label ?? t.symbol} · ${t.name}`], ['supply', tokFmt(t.supply, t.decimals) + (t.max ? ` of max ${tokFmt(t.max, t.decimals)}` : '')], ['decimals', t.decimals], ['mintable', t.mintable && !t.frozen ? 'yes' : 'no'], ['issuer', t.issuerNick ? '@' + t.issuerNick : t.issuer ?? '—'], ['holders', t.holders], ['id', t.id]])); }
    if (sub === 'create') {
      const symbol = String(need(rest[1], '<SYM>')).toUpperCase(), name = need(rest[2], '"<name>"'), decimals = Number(o.decimals ?? 0);
      const supply = tokUnits(need(o.supply, '--supply'), decimals), max = o.max ? tokUnits(o.max, decimals) : null;
      return done(`create ${symbol}`, (p) => ch.token(c.acct(), 'create', { symbol, name, decimals, supply, max, mintable: Boolean(o.mintable) }, { onProgress: p }), (r) => out(`  token id ${r.tokenId}`));
    }
    const id = await findToken(rest[1]);
    if (sub === 'send') { const to = await ch.resolve(need(rest[2], '<to>')); const amount = tokUnits(need(rest[3], '<n>'), await decimalsOf(id)); return done('token send', (p) => ch.token(c.acct(), 'send', { id, to, amount, memo: typeof o.memo === 'string' ? o.memo : null }, { onProgress: p })); }
    if (sub === 'mint') { const to = await ch.resolve(need(rest[2], '<to>')); const amount = tokUnits(need(rest[3], '<n>'), await decimalsOf(id)); return done('mint', (p) => ch.token(c.acct(), 'mint', { id, to, amount }, { onProgress: p })); }
    if (sub === 'burn') { const amount = tokUnits(need(rest[2], '<n>'), await decimalsOf(id)); return done('burn', (p) => ch.token(c.acct(), 'burn', { id, amount }, { onProgress: p })); }
    if (sub === 'freeze') return done('freeze minting', (p) => ch.token(c.acct(), 'freeze', { id }, { onProgress: p }));
    if (sub === 'retire') return done('retire', (p) => ch.token(c.acct(), 'retire', { id }, { onProgress: p }));
    throw new Error('token list | all | info | create | send | mint | burn | freeze | retire');
  }

  async function launchCmds(rest, o) {
    const ch = c.chain(), sub = rest[0] ?? 'list';
    const slip = Number(o.slip ?? 2); if (!(slip >= 0 && slip <= 50)) throw new Error('--slip 0–50 (%)');
    const minOf = (q) => (q && Number.isFinite(q.out ?? q.tokens ?? q.xpc) ? Math.floor((q.out ?? q.tokens ?? q.xpc) * (1 - slip / 100)) : 0);
    if (sub === 'list') return show(await ch.launches({}), (l) => { if (!l.length) out(K.soft('  nothing launched')); for (const x of l) out(`  ${pad(x.label ?? x.symbol, 16)} ${pad(x.status, 6)} ${pad(x.name, 26)} ${x.curve ? `${(100 * x.curve.progress).toFixed(1)}% sold` : 'pool'}  ${x.id}`); });
    if (sub === 'new') {
      const padArg = need(rest[1], '<pad: @owner or pad id>');
      const service = /^[0-9a-f]{16}$/.test(padArg) ? padArg : (await ch.padInfo(await ch.resolve(padArg))).id;
      const symbol = String(need(rest[2], '<SYM>')).toUpperCase(), name = need(rest[3], '"<name>"');
      return done(`launch ${symbol}`, (p) => ch.launch(c.acct(), { service, symbol, name, about: typeof o.about === 'string' ? o.about : '', image: typeof o.image === 'string' ? o.image : '', buy: o.buy ? toUnits(o.buy) : 0 }, { onProgress: p }), (r) => out(`  token id ${r.tokenId}`));
    }
    const id = await findToken(rest[1]);
    const info = await ch.launchInfo(id);
    if (sub === 'show') return show(info, () => kv([['token', `${info.label} · ${info.name}`], ['by', info.authorNick ? '@' + info.authorNick : info.author], ['status', info.status], ['price', `${info.price} XPC`],
      info.curve ? ['curve', `${(100 * info.curve.progress).toFixed(2)}% sold · ${xpc(info.curve.xpc)} XPC in`] : ['pool', info.pool ? `${xpc(info.pool.x)} XPC · ${tokFmt(info.pool.t ?? 0, info.decimals)} ${info.symbol}` : '—'],
      ['fees', info.fees ? `${info.fees.feeBps / 100}% (author ${info.fees.authorBps / 100}% of it)` : '—'], ['about', info.about || '—'], ['id', id]]));
    if (sub === 'quote') { const op = need(rest[2], 'buy|sell|swap'); const give = o.give === 'token' ? 'token' : 'XPC'; const amount = op === 'buy' || (op === 'swap' && give === 'XPC') ? toUnits(need(rest[3], '<amount>')) : tokUnits(need(rest[3], '<amount>'), info.decimals); return show(await ch.launchQuote(id, { op, amount, give }), (q) => kv(Object.entries(q ?? { quote: 'not available' }).map(([k, v]) => [k, String(v)]))); }
    if (sub === 'buy') { const x = toUnits(need(rest[2], '<xpc>')); const q = await ch.launchQuote(id, { op: 'buy', amount: x }); return done(`buy for ${xpc(x)} XPC`, (p) => ch.buy(c.acct(), id, x, minOf(q), { onProgress: p })); }
    if (sub === 'sell') { const n = tokUnits(need(rest[2], '<amount>'), info.decimals); const q = await ch.launchQuote(id, { op: 'sell', amount: n }); return done('sell', (p) => ch.sell(c.acct(), id, n, minOf(q), { onProgress: p })); }
    if (sub === 'swap') { const give = /^xpc$/i.test(need(rest[2], 'XPC|token')) ? 'XPC' : 'token'; const n = give === 'XPC' ? toUnits(need(rest[3], '<amount>')) : tokUnits(need(rest[3], '<amount>'), info.decimals); const q = await ch.launchQuote(id, { op: 'swap', amount: n, give }); return done('swap', (p) => ch.poolSwap(c.acct(), id, give, n, minOf(q), { onProgress: p })); }
    throw new Error('launch list | show | quote | new | buy | sell | swap');
  }

  async function padCmds(rest, o) {
    const ch = c.chain(), sub = rest[0] ?? 'show';
    if (sub === 'show') { const who = rest[1] ? await ch.resolve(rest[1]) : need(c.acct(), 'a wallet or <who>').address; return show(await ch.padInfo(who), (p) => kv([['pad id', p.id], ['open', p.open ? 'yes' : 'no'], p.open ? ['fee', `${p.feeBps / 100}% (token author ${p.authorBps / 100}% of it)`] : null, ['deposits', Object.entries(p.deposits ?? {}).map(([k, v]) => `${k} ${xpc(v)}`).join(' · ')]])); }
    if (sub === 'open') { const fee = Math.round(Number(o.fee ?? 1) * 100), author = Math.round(Number(o.author ?? 30) * 100); return done('open launchpad', (p) => ch.openLaunchpad(c.acct(), { feeBps: fee, authorBps: author }, { onProgress: p }), (r) => out(`  pad id ${r.padId} — others launch with: launch new ${r.padId} SYM "Name"`)); }
    if (sub === 'close') return done('close launchpad', (p) => ch.closeLaunchpad(c.acct(), { onProgress: p }));
    throw new Error('pad show | open | close');
  }

  async function guardCmds(rest, o) {
    const ch = c.chain(), sub = rest[0] ?? 'show';
    if (sub === 'show') {
      const who = rest[1] ?? need(c.acct(), 'a wallet or <who>').address;
      return show(await ch.guardInfo(who), (g) => {
        if (!g.guard) out(K.soft('  no protection'));
        else kv([['guardians', g.guard.guardians.map((x) => x.name).join(', ') || '—'], ['recovery needs', String(g.guard.threshold)], ['daily limit', g.guard.limit === null ? 'none' : `${xpc(g.guard.limit)} XPC · sent today ${xpc(g.sentToday)}`]]);
        if (g.pending) out(K.yellow(`  a change waits until ${day(g.pending.at)}: guardians ${g.pending.guardians.map((x) => x.name).join(', ') || '—'}, limit ${g.pending.limit === null ? 'none' : xpc(g.pending.limit)}`));
        if (g.recovery) out(K.yellow(`  guardians (${g.recovery.by.join(', ')}) ask to move everything to ${g.recovery.toName} at ${day(g.recovery.at)} — if this is not you: recover cancel`));
        if (g.guarding?.length) out(K.soft(`  you guard: ${g.guarding.map((x) => x.name).join(', ')}`));
      });
    }
    if (sub === 'set' || sub === 'off') {
      const guardians = sub === 'off' ? [] : typeof o.guardians === 'string' ? o.guardians.split(',').map((s) => s.trim()).filter(Boolean) : [];
      if (guardians.length > 5) throw new Error('up to 5 guardians');
      const limit = sub === 'off' || o.limit === undefined || o.limit === 'none' ? null : toUnits(o.limit);
      const threshold = o.threshold ? Number(o.threshold) : null;
      if (threshold !== null && !(threshold >= 1 && threshold <= guardians.length)) throw new Error(`--threshold 1–${guardians.length}`);
      return done('set protection', (p) => ch.setGuard(c.acct(), { guardians, threshold, limit }, { onProgress: p }), (r) => out(K.soft(r.delayed ? '  protection was on and no guardian co-signed: the change applies after the 7-day delay' : '  applies with the next seal')));
    }
    throw new Error('guard show | set | off');
  }

  async function recoverCmds(rest) {
    const ch = c.chain(), sub = rest[0];
    if (sub === 'start') {
      const r = await c.work('recovery request', (p) => ch.recoverRequest(c.acct(), need(rest[1], '<account>'), need(rest[2], '<new address>'), { onProgress: p }));
      const file = need(rest[3], '<file>'); writeFileSync(file, JSON.stringify(r, null, 1));
      return out(`  saved ${file} (1 signature) — other guardians: recover sign ${file} · then: recover send ${file}`);
    }
    if (sub === 'sign') { const file = need(rest[1], '<file>'); const r = await ch.signRecover(c.acct(), JSON.parse(readFileSync(file, 'utf8'))); writeFileSync(file, JSON.stringify(r, null, 1)); return out(`  ${r.sigs.length} signature(s) in ${file}`); }
    if (sub === 'send') { const r = JSON.parse(readFileSync(need(rest[1], '<file>'), 'utf8')); return done('send recovery request', () => ch.submitRecover(r), () => out(K.soft('  runs after the recovery delay unless the owner cancels'))); }
    if (sub === 'cancel') return done('cancel recovery', (p) => ch.cancelRecover(c.acct(), { onProgress: p }));
    throw new Error('recover start | sign | send | cancel');
  }

  async function profileCmds(rest, o) {
    const ch = c.chain();
    if (rest[0] === 'set') {
      const f = {}; if (typeof o.name === 'string') f.name = o.name; if (typeof o.bio === 'string') f.bio = o.bio;
      if (o.commission !== undefined) f.commission = o.commission === 'none' ? null : Number(o.commission);
      if (!Object.keys(f).length) throw new Error('profile set --name "…" --bio "…" --commission 10');
      return done('update profile', (p) => ch.setProfile(c.acct(), f, { onProgress: p }));
    }
    const who = rest[0] ?? need(c.acct(), 'a wallet or <who>').address;
    return show(await ch.profile(who), (r) => { const p = r.pending?.at(-1) ?? r.profile; kv([['address', r.address], ['nick', r.nick ? '@' + r.nick : '—'], ['name', p?.name || '—'], ['bio', p?.bio || '—'], p?.commission != null ? ['commission', `${p.commission}%`] : null, ['messenger', p?.msg ? 'on (post-quantum keys published)' : 'off'], r.pending?.length ? ['pending', 'a newer version waits for a seal'] : null]); });
  }

  async function invoiceCmds(rest, o) {
    if (rest[0] === 'new') {
      const units = toUnits(need(rest[1], '<xpc>'));
      const expires = o.expires ? Date.now() + dur(o.expires, '--expires', 60 * SEC, 365 * 864e5) : null;
      const { uri } = await makeInvoice({ to: c.acct().address, units, memo: typeof o.memo === 'string' ? o.memo : 'payment', expires, label: typeof o.label === 'string' ? o.label : '' }, c.acct());
      return c.json() ? out(JSON.stringify({ uri })) : out(`  ${uri}\n${K.soft('  signed by your key: the payer sees it really comes from you')}`);
    }
    if (rest[0] === 'pay') {
      const inv = await parseInvoice(need(rest[1], '<link>'));
      out(`  pay ${K.b(xpc(inv.units))} XPC to ${inv.label || shortA(inv.to)}${inv.memo ? ` · ${inv.memo}` : ''}${inv.signed ? K.green(' · signed ✓') : K.soft(' · not signed')}`);
      return done('pay the invoice', (p) => c.chain().payInvoice(c.acct(), inv, { onProgress: p }));
    }
    throw new Error('invoice new | pay');
  }

  async function loginCmd(rest, o) {
    const req = parseRequest(need(rest.join(' '), '<code or link from the site>'));
    const problem = requestProblem(req);
    if (problem) throw new Error(problem);
    const a = c.acct();
    const needs = describeNeeds(req.need);
    let have = null;
    if (needs.length) have = await checkNeeds(a.address, req.need, { node: (p) => c.chain().account(a.address).then((x) => x.raw) }).catch(() => null);
    if (!c.json()) {
      out('');
      kv([
        ['site', K.b(req.domain)],
        req.statement && ['says', req.statement],
        ['account', a.address],
        needs.length && ['asks for', needs.join(', ') + (have ? (have.ok ? K.green('  · you have it') : K.yellow(`  · missing: ${have.missing.join(', ')}`)) : '')],
        ['reply to', req.callback ? new URL(req.callback).host + new URL(req.callback).pathname : K.soft('none: the proof is printed for you to paste')],
        ['valid for', c.fmtDur(Math.max(0, req.expiresAt - Date.now()))],
      ]);
      out(K.soft(`  The site learns your address${have?.nick ? ' and @' + have.nick : ''}. Nothing is sent from your account and nothing is spent.`));
      out(K.soft(`  Sign in only if you are on ${req.domain} yourself right now.`));
    }
    if (!o.yes && !(c.yesNo && await c.yesNo(`Sign in to ${req.domain}?`))) { out('  not signed'); return; }
    const proof = await a.signLogin(req);
    if (!req.callback || o.print) return out(c.json() ? JSON.stringify(proof) : `  proof (paste it on the site):\n${JSON.stringify(proof)}`);
    await c.work(`send to ${req.domain}`, () => deliverProof(req, proof));
    if (c.json()) out(JSON.stringify({ ok: true, domain: req.domain })); else out(`  ${K.green('✓')} signed in to ${req.domain}: go back to the site`);
  }

  async function randCmds(rest, o) {
    const ch = c.chain();
    if (rest[0] === 'commit') {
      const { secret, c: commit } = makeSecret();
      const r = await act('commit', (p) => ch.rand(c.acct(), 'commit', { c: commit, note: typeof o.note === 'string' ? o.note : '' }, { onProgress: p }));
      if (!c.json()) { out(`  id ${r.id}\n  ${K.b('secret')} ${secret}\n${K.soft('  keep the secret; after the next seal: rand reveal <id> <secret>')}`); await c.sealed(r.id); }
      return;
    }
    if (rest[0] === 'reveal') { const id = need(rest[1], '<id>'), secret = need(rest[2], '<secret>'); return done('reveal', (p) => ch.rand(c.acct(), 'reveal', { id, secret }, { onProgress: p })); }
    if (rest[0] === 'show') { const r = await ch.randInfo(need(rest[1], '<id>')); return show(r, () => kv([['by', r.byNick ? '@' + r.byNick : r.by], ['note', r.note || '—'], ['status', r.secret ? 'revealed' : 'waiting for reveal'], r.result ? ['result', r.result] : null, r.check ? ['check', r.check] : null])); }
    throw new Error('rand commit | reveal | show');
  }

  async function explorer(cmd, rest, o) {
    const ch = c.chain();
    if (cmd === 'stats') return show(await ch.stats(), (s) => kv(Object.entries(s).filter(([, v]) => typeof v !== 'object').map(([k, v]) => [k, typeof v === 'number' ? v.toLocaleString('en-US') : String(v)])));
    if (cmd === 'recent') return show(await ch.recent(), (r) => { for (const x of (r.items ?? r).slice(0, Number(rest[0]) || 20)) out(`  ${day(x.time)}  ${evt(x, shortA)}  ${K.soft((x.id ?? '').slice(0, 12))}`); });
    if (cmd === 'seal') { const s = await ch.seal(need(rest[0], '<height>')); return show(s, () => kv(Object.entries(s).filter(([, v]) => typeof v !== 'object' || v === null).map(([k, v]) => [k, k === 'time' ? day(v) : String(v)]))); }
    if (cmd === 'tx') {
      const r = await ch.tx(need(rest[0], '<id>'));
      return show(r, () => {
        const x = r.object ?? {};
        kv([['state', r.state ?? '—'], ['kind', x.kind ?? (x.moves ? (x.lock ? 'stake' : x.nick ? `nick ${x.nick.op}` : 'transfer') : '—')], x.from ? ['from', x.from.length > 60 ? addressOf(x.from) : x.from] : null, x.to ? ['to', x.to] : null,
          x.moves ? ['amount', `${xpc(x.moves.reduce((n, m) => n + m.ranges.reduce((s, [a, b]) => s + b - a + 1, 0), 0))} XPC`] : null, x.op ? ['op', x.op] : null, x.memo ? ['memo', x.memo] : null, x.time ? ['time', day(x.time)] : null,
          x.u ? ['signature', `Ed25519 + ML-DSA-87 · ${x.u.length / 2} bytes`] : null, ['id', x.z ?? rest[0]]]);
      });
    }
    if (cmd === 'account') {
      const who = need(rest[0], '<who>'); const a = await ch.resolve(who);
      const [acc, prof, toks] = await Promise.all([ch.account(a), ch.profile(a).catch(() => null), ch.tokensOf(a).catch(() => [])]);
      const staked = (acc.raw.unspent ?? []).filter((u) => u.lock).reduce((n, u) => n + u.ranges.reduce((s, [x, y]) => s + y - x + 1, 0), 0);
      return show({ ...acc, raw: undefined, staked, profile: prof?.profile ?? null, tokens: toks }, () => kv([['address', a], ['nick', acc.nick ? '@' + acc.nick : '—'], ['free', `${xpc(acc.balance)} XPC`], ['staked', `${xpc(staked)} XPC`], ['incoming', `${xpc(acc.pending - staked > 0 ? acc.pending - staked : 0)} XPC`], prof?.profile?.name ? ['name', prof.profile.name] : null, toks.length ? ['tokens', toks.map((t) => `${tokFmt(t.amount, t.decimals ?? 0)} ${t.label ?? t.symbol}`).join(', ')] : null]));
    }
    if (cmd === 'watch') {
      const until = Date.now() + (Number(rest[0]) || 60) * SEC; const seen = new Set(); let first = true;
      out(K.soft(`  live events for ${Number(rest[0]) || 60}s…`));
      while (Date.now() < until) {
        const r = await ch.recent().catch(() => null);
        const items = (r?.items ?? r ?? []).slice().reverse();
        for (const x of items) { const k = x.id ?? x.z ?? JSON.stringify(x); if (seen.has(k)) continue; seen.add(k); if (!first) out(c.json() ? JSON.stringify(x) : `  ${day(x.time)}  ${evt(x, shortA)}`); }
        first = false; await new Promise((res) => setTimeout(res, 3000));
      }
      return;
    }
  }

  return {
    async run(cmd, rest, o) {
      switch (cmd) {
        case 'validators': case 'stake': case 'unstake': await stakeCmds(cmd, rest, o); return true;
        case 'gov': await govCmds(rest, o); return true;
        case 'deal': await dealCmds(rest, o); return true;
        case 'htlc': await htlcCmds(rest, o); return true;
        case 'vault': await vaultCmds(rest, o); return true;
        case 'sub': await subCmds(rest, o); return true;
        case 'later': await laterCmds(rest, o); return true;
        case 'offer': await offerCmds(rest, o); return true;
        case 'token': await tokenCmds(rest, o); return true;
        case 'launch': await launchCmds(rest, o); return true;
        case 'pad': await padCmds(rest, o); return true;
        case 'guard': await guardCmds(rest, o); return true;
        case 'recover': await recoverCmds(rest, o); return true;
        case 'profile': await profileCmds(rest, o); return true;
        case 'invoice': await invoiceCmds(rest, o); return true;
        case 'rand': await randCmds(rest, o); return true;
        case 'login': await loginCmd(rest, o); return true;
        case 'account': case 'tx': case 'seal': case 'recent': case 'stats': case 'watch': await explorer(cmd, rest, o); return true;
        default: return false;
      }
    },
  };
}

return { HELP2, CMDS2, SUB2, isReadOnly, extraCommands };
})();

const __cc_trust = (() => {
// xchain console · trust: the wallet checks the nodes instead of believing the first one that answers.
//
//   network pin   every node must be on the expected network (mainnet id built in; a custom node list pins the first
//                 network it meets, in config.json). A node of another network is dropped for the session.
//   cross-check   balances, @nick → address and "is it final" are asked from every good node at once and compared.
//                 Nodes that disagree are named; a payment to a nick the nodes disagree about is refused.
//   receipts      every payment this wallet signs is written to ~/.xchain/receipts.jsonl; `check <id>` asks the
//                 nodes again later.
//   doctor        one screen that says what works and what does not: this copy, crypto, files, nodes, clock.
//
// Nodes cannot spend your coins (every transfer is signed here), but a dishonest or broken node could show wrong
// figures or a wrong address for a nick. This module is what makes that visible.

const { readFileSync, appendFileSync, existsSync, statSync, readdirSync, mkdirSync } = __node_fs;
const { join } = __node_path;
const { NICK_RE, isAddress } = __xchain;

const MAINNET = 'cdb6378914f47269c621504e51accb8fe8826d53985461f6152df8742568cab3e03a384619b17f7a9a38585e6ee93d1d';
const MAX_NODES = 6;          // asked at once
const HEIGHT_SLACK = 3;       // seals two healthy nodes may differ by
const PROBE_MS = 6000;

const host = (u) => String(u).replace(/^https?:\/\//, '');
const nick = (s) => String(s ?? '').trim().replace(/^@/, '').toLowerCase();

async function getJ(base, path, ms = PROBE_MS) {
  const t0 = performance.now();
  const r = await fetch(base + path, { signal: AbortSignal.timeout(ms) });
  const t1 = performance.now();
  const body = await r.json().catch(() => ({}));
  const date = Date.parse(r.headers.get('date') ?? '');
  return { status: r.status, ok: r.ok, body, ms: Math.round(t1 - t0), skew: Number.isFinite(date) ? date - (Date.now() - (t1 - t0) / 2) : null };
}

function makeTrust({ nodes, cfg, saveCfg, home, isDefault }) {
  const bad = new Map();        // node → why it is not used this session
  let last = null;              // the last survey
  let lastAt = 0;

  // The network we expect: XCHAIN_NET, then the one pinned in config.json, then mainnet for the built-in node list.
  const expected = () => process.env.XCHAIN_NET || cfg().net || (isDefault() ? MAINNET : null);

  async function probe(n) {
    try {
      const r = await getJ(n, '/chain');
      if (!r.ok || typeof r.body.net !== 'string') return { n, ok: false, err: `HTTP ${r.status}`, ms: r.ms };
      const b = r.body;
      return { n, ok: true, ms: r.ms, skew: r.skew, net: b.net, height: b.height, commit: b.commit ?? null, protocol: b.protocol ?? null, build: b.build ?? null, test: Boolean(b.testnet || b.dev) };
    } catch (e) { return { n, ok: false, err: e.name === 'TimeoutError' ? 'no answer in 6 s' : e.message }; }
  }

  // Ask every node (up to MAX_NODES) at once; pin the network; mark the ones to avoid.
  async function survey({ fresh = false } = {}) {
    if (!fresh && last && Date.now() - lastAt < 30_000) return last;
    const list = nodes().slice(0, MAX_NODES);
    const rows = await Promise.all(list.map(probe));
    let exp = expected();
    if (!exp) {
      // first contact with a custom node list: pin the network most of them are on
      const votes = new Map();
      for (const r of rows) if (r.ok) votes.set(r.net, (votes.get(r.net) ?? 0) + 1);
      // mainnet wins whenever one node is on it; otherwise a clear majority; a tie pins nothing
      const ranked = [...votes].sort((a, b) => b[1] - a[1]);
      const top = votes.has(MAINNET) ? [MAINNET] : ranked.length === 1 || (ranked[0] && ranked[0][1] > ranked[1][1]) ? ranked[0] : null;
      if (top) { exp = top[0]; const c = cfg(); c.net = exp; saveCfg(c); }
    }
    for (const r of rows) {
      r.netOk = r.ok && (!exp || r.net === exp);
      if (r.ok && !r.netOk) bad.set(r.n, `another network (${r.net.slice(0, 8)}…)`);
    }
    const good = rows.filter((r) => r.netOk);
    const top = Math.max(0, ...good.map((r) => r.height));
    for (const r of good) r.behind = top - r.height > HEIGHT_SLACK ? top - r.height : 0;
    last = { expected: exp, rows, good, top, synced: good.filter((r) => !r.behind) };
    lastAt = Date.now();
    return last;
  }

  // Nodes to use: those not marked bad (wrong network). Unknown ones stay in the list (they may be down for now).
  const usable = () => nodes().filter((n) => !bad.has(n));

  // Ask a path from every good, synced node at once and group the answers by what matters (project).
  async function cross(path, project) {
    const s = await survey();
    const use = (s.synced.length ? s.synced : s.good).map((r) => r.n);
    if (!use.length) throw new Error('no node of this network answered');
    const answers = await Promise.all(use.map(async (n) => {
      try { const r = await getJ(n, path, 12_000); return { n, status: r.status, body: r.body }; } catch (e) { return { n, err: e.message }; }
    }));
    const groups = new Map();
    for (const a of answers) {
      if (a.err) continue;
      const v = project(a);
      const k = JSON.stringify(v);
      const g = groups.get(k) ?? { value: v, nodes: [] };
      g.nodes.push(a.n);
      groups.set(k, g);
    }
    const sorted = [...groups.values()].sort((a, b) => b.nodes.length - a.nodes.length);
    const asked = answers.filter((a) => !a.err).length;
    return { value: sorted[0]?.value, agree: sorted[0]?.nodes.length ?? 0, asked, total: use.length, split: sorted.length > 1, groups: sorted, failed: answers.filter((a) => a.err).map((a) => a.n) };
  }

  const verdict = (c) => (c.asked <= 1 ? `1 node${c.total > 1 ? `, ${c.total - c.asked} silent` : ''} · add another to cross-check` : c.split ? `NODES DISAGREE: ${c.groups.map((g) => `${g.nodes.map(host).join(', ')}`).join(' vs ')}` : `${c.agree}/${c.asked} nodes agree`);

  // @nick → address, the same on every node, or an error. An x… address is returned as it is.
  async function resolve(who) {
    const s = String(who ?? '').trim();
    if (isAddress(s)) return { address: s, note: 'address' };
    const n = nick(s);
    if (!NICK_RE.test(n)) throw new Error('recipient must be @nick or an x… address');
    const c = await cross(`/nick/${encodeURIComponent(n)}`, (a) => (a.status === 404 ? null : a.body.address ?? null));
    if (c.split) throw new Error(`nodes give different addresses for @${n} — not sending. ${verdict(c)}`);
    if (!c.value) throw new Error(`@${n} does not exist`);
    return { address: c.value, note: verdict(c) };
  }

  // The account as most nodes see it, with how many agree (compared on the unspent set, not on timing details).
  async function account(addr) {
    const c = await cross(`/account/${addr}`, (a) => (a.body.unspent ?? []).map((u) => [u.parent, u.ranges, Boolean(u.final), u.lock ?? null]).sort((x, y) => (x[0] < y[0] ? -1 : 1)));
    return { ...c, note: verdict(c) };
  }

  // Is this action final, and on how many nodes?
  async function final(id) {
    const c = await cross(`/x/${id}`, (a) => (a.status === 404 ? { state: 'unknown' } : { state: a.body.state, h: a.body.h ?? null }));
    const fin = c.groups.filter((g) => g.value.state === 'final').reduce((n, g) => n + g.nodes.length, 0);
    return { ...c, fin, note: c.asked <= 1 ? `final on 1 node · add another to cross-check` : `final on ${fin}/${c.asked} nodes` };
  }

  // ---- receipts ----
  const RECEIPTS = join(home, 'receipts.jsonl');
  function receipt(r) { try { mkdirSync(home, { recursive: true }); appendFileSync(RECEIPTS, JSON.stringify({ time: Date.now(), ...r }) + '\n'); } catch { /* read-only disk: the payment still went */ } }
  function receipts(addr = null) {
    if (!existsSync(RECEIPTS)) return [];
    return readFileSync(RECEIPTS, 'utf8').split('\n').filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter((r) => r && (!addr || r.from === addr));
  }

  return { expected, survey, usable, cross, resolve, account, final, receipt, receipts, bad, verdict, host };
}

// ---- doctor: what works and what does not ----
async function doctor({ trust, out, K, pad, version, releasePub, home, cfg, selfTest, chainLine }) {
  const ok = (s) => `  ${K.green('✓')} ${s}`, no = (s) => `  ${K.red('✗')} ${s}`, warn = (s) => `  ${K.yellow('!')} ${s}`;
  let problems = 0;
  const P = (s) => { problems++; out(no(s)); };
  out(K.b(`xchain ${version} · doctor`));
  out('');
  out(K.b('THIS COPY'));
  out(releasePub ? ok(`release key built in · check a copy with: xchain verify xchain.mjs xchain-cli.json`) : warn('source checkout: no release key built in (fine for development)'));
  out(ok(`Node.js ${process.versions.node} on ${process.platform}`));
  try { out(ok(`crypto self-test: ${await selfTest()}`)); } catch (e) { P(`crypto self-test: ${e.message} — do not use this copy`); }

  out('');
  out(K.b('FILES'));
  const c = cfg();
  out(ok(`home ${home}`));
  for (const w of c.wallets ?? []) {
    const f = join(home, 'wallets', `${w.name}.json`);
    if (!existsSync(f)) { P(`wallet ${w.name}: file missing (${f})`); continue; }
    let blob = null;
    try { blob = JSON.parse(readFileSync(f, 'utf8')); } catch { P(`wallet ${w.name}: the file is damaged`); continue; }
    const mode = process.platform === 'win32' ? null : statSync(f).mode & 0o777;
    const note = mode !== null && mode & 0o077 ? K.yellow(` · readable by others (chmod 600 ${f})`) : '';
    if (mode !== null && mode & 0o077) problems++;
    out(ok(`wallet ${w.name} · ${w.address.slice(0, 10)}… · encrypted${blob?.kdf ? ` (${blob.kdf})` : ''}${note}`));
  }
  if (!(c.wallets ?? []).length) out(warn('no wallet on this computer yet'));
  const extra = existsSync(join(home, 'wallets')) ? readdirSync(join(home, 'wallets')).filter((f) => f.endsWith('.json') && !(c.wallets ?? []).some((w) => `${w.name}.json` === f)) : [];
  if (extra.length) out(warn(`wallet files not in the list: ${extra.join(', ')}`));
  out(K.soft('    your 24 words on paper are the only backup — keep them offline'));

  out('');
  out(K.b('NETWORK'));
  const s = await trust.survey({ fresh: true });
  const exp = s.expected;
  out(exp ? ok(`pinned network ${exp.slice(0, 16)}…${exp === MAINNET ? ' (mainnet)' : ''}`) : warn('no network pinned yet (no node answered)'));
  const w = Math.max(20, ...s.rows.map((r) => trust.host(r.n).length));
  for (const r of s.rows) {
    const name = pad(trust.host(r.n), w);
    if (!r.ok) { out(no(`${name}  ${r.err}`)); continue; }
    if (!r.netOk) { P(`${name}  ANOTHER NETWORK ${r.net.slice(0, 12)}… — not used`); continue; }
    const lag = r.behind ? K.yellow(` · ${r.behind} seals behind`) : '';
    out(ok(`${name}  seal #${r.height.toLocaleString('en-US')} · ${r.ms} ms · code ${r.commit ?? '?'} · protocol ${r.protocol ?? '?'}${lag}`));
  }
  if (!s.good.length) P('no node of this network answered — the wallet cannot see the chain now');
  else if (s.good.length === 1) out(warn('only one node: figures cannot be cross-checked · add another: xchain node add https://…'));
  else out(ok(`${s.synced.length}/${s.good.length} nodes in sync`));

  if (s.good.length && chainLine) { const l = await chainLine(); out(l); if (l.includes('✗')) problems++; }
  const skews = s.good.map((r) => r.skew).filter((x) => x !== null);
  if (skews.length) {
    const sk = skews.sort((a, b) => a - b)[Math.floor(skews.length / 2)];
    const abs = Math.abs(sk) / 1000;
    if (abs > 120) P(`clock is ${abs.toFixed(0)} s ${sk > 0 ? 'behind' : 'ahead of'} the network — undo windows and deadlines will be off; fix the system time`);
    else out(ok(`clock within ${Math.max(1, Math.round(abs))} s of the network`));
  }

  out('');
  out(problems ? K.red(`${problems} problem${problems === 1 ? '' : 's'} found`) : K.green('all checks passed'));
  return problems;
}

return { MAINNET, makeTrust, doctor };
})();

const __cc_checkpoint = (() => {
// Light-client checkpoint (written by tools/pin-checkpoint.mjs from node.xchaincorex.com on 2026-12-08).
// The epoch-change seal #18851 and the validator set it names. The wallet trusts this set and walks forward from it.
const CHECKPOINT = {"net":"cdb6378914f47269c621504e51accb8fe8826d53985461f6152df8742568cab3e03a384619b17f7a9a38585e6ee93d1d","h":18851,"seal":"1f7d6508ac27ba6490ff12278d42f5efb398a991e3aef672b93553e4fb6f24fbc4e4174f35e5e90cbda2032fcab9b823","time":1796744710419,"epochMs":21600000,"set":[{"pub":"1b43109da8b9db478b51d69b39ea452fd656cf2873ad297132a197dd876e740b7ce7edbf447a00bbf84b2be415af53e6e1710b45fb1523c4ca959dcd2000e21aeee40fc5980b6e123e312573b7e78386f72cfe7eac7e4d8bec8f2412e133899c58da2fc26e1c8cc3ae9bb404df17e0f3b6807996ef804a6165b1be6dd8f8a0b7b6fd7a95fb2a9cfb12278d0b78e9092630a271fcad93e29d528933849ae64f1b6be124f304291c0563bc88709bfaf5dcdaca2ea6f5fb2ca73b39b91308e678d572f652561609596dac172e83b76ac5751b34b07ab48b17e2afc073ed14d657210c0783182bf00695e371164d5d5b81ebb07f37eb783626311ffd597685d45dbaac1d870c049c2d65c1a8d0b9aa154a518ee0022cdcc1b3900b980cc70e24257ab4eff92c33275991ad1f85fcfbc5b05f61f7afdda1b4488b2fd7a0d393faf8c550601f4e803044d3b3b9f286e5c9ee63cad6b633169a23c7ffe42ad8ff990970c70b76ec68c13c037cd47af7de2092f61fbbc315897b3957b5b2bf46e02e85aa2be2681810eb3a4a405096556cd703d5ca09450213b29fd99b36ac14c675f37e570e4b29b3253bd1db9d3a4caa0bf3dca44e826d698554ea24bd12b738f2c033def44a42eb9a1ac9a1edc178c625a38b407b5915c9c40efd0410d2f7ad04aa14981c534466638638c333c34220d586e6b69b1b23835dc082929a499be579bc038ff2e161777d5b7a03a5459aa6a289a4527491263baacd66861094090d4348733df32705c0d609f3d9b15a2849bd99a570a2c2e529faa6d1ac20beea58c6ec71e004800052da164273f0a45d7f4b97e0623fddc4a8d7b3eb0b0f8c48bf792f257e1ee8202b56154255a8d66b7d6b9fdeeb002d1774f6e5fa5795c80c9d14d57d817aa4526103b214a59c2a8feffec000f938760d4625b1870dbf658295c4cc350af97ed03a627e108f0c88918d77b5553c9cfe8d6db214f85b94b1351e48a3e64aa4d3bae8d17d7082ceeea39d55a604295f32dfa2b0a21ed58e1b6cc73a28e1ad4e72269ca9516e96809d023a329fe6feb07915de38a378d88664bd6415789255f5403175db01e83df97310df460566ca377286b8714905af21c9dcd95ba355f78d86f94c34c3e7c0504105bee351b66a4914947bcde61461ad95f6ebe5700c5ab15cd873a205138f50891992889a8e96557368e4e971d46d2909b566269904ef7b7ffc0f58979f46d9851a2755b626011b48884649eaf90d0b16a790ea0abdea94b836877dd9874fa06b3989c9701974edd6b1b0467f4c1d40a9e51e46fcef9b72c006983c03813de5359d53de794882355e964b331f1d7e831ebaa03533477822de807ca1370a107df3b3e320644f71515446d909e65723c928aa47a3196fa675853489b747a7dfc5754d3e3671c989d8eebf18e86fc3a88c1c8f403f97170197c260dd1466e66075d1d29ab80b4ea3e7ffba847fcb15adbf681ac72d755f9d9277a5e58d125221f73473e0d2cff32a3d48fa48832e517733a9472ce3269f39c5debc61bccb2566e1c494193ce43af4c394cef81988b75f4ececcc74697d60f3fd9539623c8c01e066ebbddac587827dab034b385212fb3cc833ce31ac25a80ca7e4a4fcb232d404801925dfff4778317c61fabad292d89f71b13a25d408d539ff040a022913278477348e24898030c0f5f6a76724c4a945ee91b3c4b78cf30eeb98b018e48d5a463566ba7294134a8b6a83e63abf35039cdaf2e4ef9b7b9f45b4364ba6be9f6e4b1beb26a5752492fbebb553c376f7a442e024ba291aaddbc48e32207421d9c683d0c8b2a7363d7130994ada2ccbe5547be26eac657d161112eb702cd1c4839dc89a1a97982c1fab701eca3398af1ffc74ed5d589cc2c9068d6b29a7852fbbf71532cbbdf97a250f6512f160cf17da5efd58c946a9fb4723af2cea81f5982d2352cf9123bd36530934554d2b13283b5a1a2347e46be64993b582ab8ae2c0067fbcc00605e413de7b2eb035cf27e88a2a182e97b547bff1ec3f4f3934c0df8355cd98082607b1bfe228a858e86fa21d5d51ac2aec3f661fe9a4d38618b0c077da28c70e3b367c6414ee0798fb6449e6da7a84c30d75b618b9ab78ef582d21db78262e33d567863c166af8aefe0947b1bed0ef8ba526126e55ba8781ae65904fffc2f5baef17b03b265a78d87df448182533fc0d7db981bae9755ee6c527a922ba3cf92ebd232b382a2c5638fab550d5f4c9938dedce531b49009d5d12bde266c544acea034b87f1e2701fcf49edeaa7dd080414fe93b4e9f3fcaa7c5158e01b34da837655108679046be1e616aaef2cc76d887ab16065f8ba44e96c01a4ec4b397db3108c3281ac575e1a497c05b99c23772759d81fc06110a7478e42610bee83f41a4f3585c18cddc704788d439b9cfdaa6f3ecf558025ddb858d41a4f94a1e47c211326104e09eb80623d84d5f3d96ca1d3b434a0350bec3f7e8142d88fe105c5c65784742e9a94dc8356a8dc326b110b0fc11c8af25650e8587fc7bdd059557f14313cbba92d7f788951d692f01dd59532022efb61677321794ea0893947a7ecb6e2ca9ddb80dd2a277f74a0fba7b79adbab8886f87ac030d29b5d355d8f3c03c9acb906cacc491731f2e4a896b388c0d55c8777038b835975e4bfbe7f8b1e826af2f6f8669ba0f612a8e32c774ac8972ab171346603fd302ceb9aec62823daa4c029a31a9d82ac56e8472f0592e89eca070d3887058a5e772713cdcc8482838a16b690413a6baa355d40c3129d7d1ca17ac9fd686846d6170f3d7c250f5925ba5784d378be81ec5393fcf1722638935b2ae245d8d247642a8af961882c8b49c5837d9f5da2c64d27336cc750047c1bf850b3bf7e70007c98faebb1de95d4d3f9734fcaacf72cb5c2ed76c6585dbed33f90092f923d5206dec32a29dc413e0da4810d6fc414c22ffed81db495924008c80b117e432ef05aba0a7c7ae39a440fcf344ebf52ceb8766c55f74b90c70ffce3b992a438e41acff4de116b13931599c5f0c8b1a8ad3b731abb97314000c204297cff2ec5a4ad56601521be9e88d315dc78e02e4cee16f6764cb1dc69753403ed82e5b67ec707349e776c1fc94681d64e401af66c2256c9c9819296068b1c7dcababc884b622ed6358c93bca38370f6c505c89e515734c600df8282e90c0ff4efbceb9ab731d5117646d066e97045c6de7842e70566d2e6a244f9bdfc12acd51182c7c4ab1d787f3469ccc9c38669fd943112bd3e91d6b731faa260a3f335c08f0f645e3cbfdc773d009070411ecab48a63e53db8f3a052d3dd3c3ad113fc131db1d850ee56073cad8501e1ea145a3ad4229fa37a8348aadd96fa64ec5ee9584f101b0533fbabae1ad535ee24369f2d614e1d54a6356e96b213b26998581996f012db8d06539f1ba7ab7a8051d28d4f61805e17be1d6c3270e6689ba30f95ac3d113b23f2a1bee27ac7783868d64e0e8c049b94787e11aa3dd6e8ff4acf6156b8bfb3847ab5e8f17c8369b91ef0dea7ca5e4c1b6c0d61ad890b090e5256df9ee9259aad9e3eb6a68e5a0c4672f9b9dbb42015298f40f4fe16e75f3f9a3077c68a42ab6555d9a96101b7d7962a95a1d658ce094b338ed5871d69d5fc6b445f7489063b913767dc0160b71d19d92ec606015dae71fd22029e470cb24bcfa696150167f27f7e9abb","weight":100000000},{"pub":"bcfd60013ef71f7f03fd921f93027b4686bfe96c7c3d6ac4b5798b9a08f5283ad3990025b6c6c94c59daa294df7b88b1d98627e501b1f16e60ca1614d310a6f8e51539dd3367de700c82def7ea02a46e023d3c45d0eceed813b7cf817b2f67f668a5a57c8a9731b2d66953521d40d03bd73528934345ae58e9ecfab453489881f0886c40fd9fc10601da4a18b9a8731e2a383e13f824760f1f40f8a6a652cbb1f198deb2f293f8b5b60e80f230e0b2e5ba017636441a8c1ddb052091320e48f427bac21ed0746cef8380624b3dc3bc520fdc4768bb4177f66cea990820fd45f5b3c3b0d97747b931457b67824dab8320e81d6762cfc29708b480704424f89625396499cf5a43fe05aeeaa7e03ee292c8b4c47510d60732bf339094768b852fa87ac67264f2986e9f0a625da084d1a29d28ba992bfccf832c5a9877c4fd70d6765c1ee8e34b03c1dcfd5266258e25f0461c420f8cc771ce108c4273f1f462eaf6393998ac4837ecaf8268a21dc72397dccf9dc3dcd8b4aae787daa926a09137ed041b7d30f8004f36830ff9f6ae5095a1d8bfbfe76dcc90bf081d325d796365c6f8bea0e4f03d2a9c39861ce8b7202901cab00ccf9a60358eef868df13e5850c08110fd8879bcc56ac0975a8330b94ba07ee1b88c62463f69504e8981de155ea82f8c2236baf6e44e618cfb86d1a25e143e6a4de0c394a26ee9ce5af776a72f47b05faa793bdfea32a56b8daafb32fe09f1b32fac53a11b97be2a9fc39a124a82228a76b7b32877cded691b43265ecf9289d7df20b8acf1375d31b1c270aa6818d189bc1c4b57e3243b7fbc2e9270e7e8920d67bf9021d81b633e332bbb944e51951150ca135f0d564ea59aed7d960b07793ec034dda5fecece99bff5c41f59f5db25319b3a50d142bb3a4082db97576a0a6477d3f2ebc3a3130ea6238af35f0dfefb13abec88998c1847c327ddd0ae6422b89cda14473dc90f634ca76a8d5913d0e80c4beb104851559c4aa66515042baee0de1665edbf3bbfab0bee081aa229be36e65eb6fd78830099169668af0013542f62881622b297560db4d2156d9bf8a112d619a7c9212dc99bcf9ae7746aff0af43c41be6b7d1ac4fd13d315785a821680ee9f91691ffef191bf56a2f4e9ebf3b4856a55250608f5a9c26f52fa1afdbd8d97e150e89d785b2083d8f985697ba5a491446e4704840d8359b9e7843a665b493bf286e27326cf7ee56f31b818fab1a5dde55d06cf66a836de436b1e9b91055fa4ba9450f8c57784337a9b42fb098889bc01c54fa1dd12145640f9f01db8508f912c812f1db3cfc8586ef5212f357957e4ffc6b6c92b21e319b81cc8f7f8118294b24e2b005e5039b0104170076c210c6980a01f653a43632085d817a24b547fbfb353b02df869a2116db966045c819d34d8d2f7a26c5e0d4b8bba02c44f102adcf3d4451533e6afd5579506b43db9c3224f2e87d6a112aa21e07c9e36575446758b6c6c8b668cc3ef019a6d406deff2aae2957625c901eddad785830aaa6ca1e2ab2acb8e03f51b622a0871a87d82a16bac15f2502e23cfa402758fcc562ae764222231215d607b43ca88c3cc7c31345e7248a04d1903bf7459934e797bc42b1cd14060b717938b66b0ba124f3b44b5b6689895dcc89590e02f94409a9236d5b3a10a7b4a408821b2c59c89d724a4ee621fed056d58fd7910f9a791a39ced9ff4ed952b81d5ccaf4b92ba7a6759c7c2d405e505869a9b3555b0b9e48bf0a64b1ac2333569d1b139c8e43bdc2fbf340579e81f5538dcacf23abb4e2f9dcd59cc6d5201d43489a9f075265efdd90b412799cc8cdd6049093cdf2bab2d538ff1803cee86b4d22376e94c21e75c306f26fd84a903f026b7db2dc287fa3a8827e47349553fc3de57887482f05bb372a9b939de4950445787869bbc3edae8a6344186df637fe1bcef5fa50bbc84d1c00fdf1e91129986cd0aab6005bedf7d8d94725c8537748b638ac9f6d63d370fc8fec5f4a6f247a5b62e3b7c25dec9b2e190dae624cd3e406f2a5d5c600fc7604e38d0ea1bba689bd0c6fb3688409e2f11cc401e1904311afc1c934af55ec6ab4b7240bfd709329808ee7f7436a433757b1dd2c1ef8ea1283bce8073f4c506300607c1cca4652b74c6f57d7a4f40d5db52fb048779617f992ad52dac984ef03e3ac774cf15bb67d87f78ef443f26480189d1d0598074aec0a631dbb033224b895f870271f8dd77b16e54715e4f8f57ec5ea1b07d0702d2679b7f01a47d4533f8ca8baf21aa3ea693fa3366979c03ef72ee0a43f2665f47225edc4e77daed41377a3bb796dd8ef388dc5ea77ad8e0df44b342d0cb5b3a00c6067171f4c2fce26db59a424a03336c2c31c99976cc387c3127ce52fe6d354547b01bf4c38f39792843bf948a50b7ccc8bef39f0bb56be7f532807c4911148fc225fb990c41c1f6d44fb2d0ae29552ffce6ea0520f5670d59cebbd99f7ee9c9904e5fc26deb6a3602f9b95428f225c3d275d6e8c5bb1991f5a3378f5eb44136c11a59bcbc97c766912bc6bacd821f0a9731d396b78ffb66aa117805d199fabb0959107136bfb4a86e24cbe8915e4aba6c043d4d1b1b808ec2a98f81269dc7a8b53c7540023ea8c0e68150a8e158509be5f99a100917a5e3e4179e2259459e22ef0a831175b3c60d4e4e44704f85fc7b7a4599c7fb7b65ae306b34a4b82eff29a9f05daaa8b18ee7a8a70e78b5add7423ca21717af0211bd8acc4292a8cc2f5bb56f5427bcc0c7288a0713212f90b438d0cc5d950be6d0e0925c33e4e5e0612d5b3c8c4d24a0624f9f701b43edbc7ea3c0143a377b962e577b37af0b7347cc4e7a24a00ef6021eb8528d4cce1f57b7aec063f827cd7845c30b37b325c42269b7a4faa70a526542ee46d30cb1d1af71c3fce6732f5a792d845c3d6611ea0164662c370a877e2fb317a859cc539935d69bcd308966b401eefa486e9f02abe89a3ea63f4622d709c25306673d7315ae21d120412fd7a8883d80a9826b1db13fb7b82335e5710d2ec1b38ad83e7b4ba84fdd140f2dd702d4d40601e2cfa85391568af4f59afbf3b7f94921a8a608b36a977e8f7c3dff0882c7d0b92d29083deee822771345ee2f17788200031aea31f608524480739c70b560dba25fbebcbf247799f2c686603cfbbec6cf722724d05aeee4273fd1b307a5d67430465555968041f6c9caaa5003ff2d53a0ce07426d036437b18571382d78ed51279a9dcd7ac6b552a3e468aefe8eaf8ec45a99cd47d68a9fbfbc6cd9858ed2da49188dc185d4b3e1caeebbd944f1762b38a7b7817bf7ceca28c4115a89b2662bc0c70bf0522b07d759d3d3928927658bcd7d62517ebbb4704a8c54ac66d50192ee1bd3046522c429c8d42526a3a4aa30d56940ee2bca49656d0701e7d61ae4084142d620d008a70c0c2461c2b88cb3ab503de2ca4d529eb07a943d99747e14325522482e5029bc1ef1418b6690a6fa49e0db96c64e5ddcf9621801e0e2b81418dcfa209800a0b1c37fa7a1986f4b7753d8ad933a345c57a60e84b380c0dec6372096edac1550d3403c3901491f3b317063eb1f869f9bdd77b16f1078419040ae2dc731d961f8740c1590247f349e9f5f4ce691e2d1965483e2ff4e8cd74d3fbb3d876eb54f13e3a68c70f559bdb1eea2ce0b6b4516f12c5e9989e5f8eee75483ddfe7e","weight":36380000},{"pub":"77a2df1d2121eb622ead0acdb4da1df2d528d3902a2d5b02b88ef1c51fe76678e9d56038a9bd76cdf1964d9bc23848469de2080c9b8f17fa8aa35ba7d0f4c0e36506a514190ada02d372c96beb0db6db830939bad1ec18fabb481e368add33d089f5c8739a2f959bcb5df57b6cbca754ce6d3fa474d0e698753a406f1051281d028e65d2f5b2f9649b6ca3203b209ffc8a382b1fe38421146967d2beb37db23354a801590413ffd0152c707d13fb96452d2d1646da7e17d80cca13b2627fb5f10e2537610c5784f54d890ec9352e9597b262354825347e412e11b6c240a8babdebb0edcafad8d64fb1db5a96cd2c0b75e1d3415d770a21213951d4934295a554d52dda9f94267135cba4b32016ca4d2a885e86e0c326856fb44aeb67eef4c61f08884c299cc1a888505f8ac8f22526fbfa042d7f8626fe595cab76bb5073aaa1453c556abd2b3dc6015671b1de2c417fbe66613e997869a905b4f6431b167a98dd5fca8a5bcf8e159c3756031ab9fc9a2c035a5df05c1ad71205cd9ad050e7986444a43c789df8e73de2a551f9357e84412d08f6f80302a7dab7413f2c0167f0c8c1f13f56ce7b121e0b27810919388b540fc4d82f4bab8a2a9d66f653a3241a6eeb919fb721608d0f06dd4dedfef4fa05869ca57c37ffedf177876c222c67c6bb9ff63ae75bc0b7c06b7da5aa3ecfbf7e6fbf6eda6bb7a5f05535a3514a4b75c2cb3f52342c8cf95622ebad3fbf9b601291d1f9ee001a23000f6c74b520b55b0d3d95044c92578e3030b54c68ad2df28d27a3e87934cddef43d70d5fc0f00a9bd3e8ca20032c6f110be30edd9e71afb2c007a5f4e2b9c7b147065b13abd347a098c7698c24e8ebff66571f96e6538ea3c4b736d5d18d2ba8d78b5076d979b166095167d5f831acb72e1688434583f37ed8b05b698cb9194bb2549c33fa435b09135930b42fb0054c3c6dc8ed9497752a816d4dc7daf0c66302102eec6657a995b937978f87074666cd7e0f4bcc4ee1e33bafbfa92496762f72fc201c4e475697152e2055dafb72c309ce8b5bed83ac935cb5846d7c9a04a71732b34701e6dd42cba01398fb6213c5eaf675e0cb37f973f46d7da04124ca669b3f8cc247882e02aaf3b1ae73eb454b44591f3b957f683971e476d935cbe82be899c97fdb411ccf055f0496e54d7da680de688b45f65d3d693728166361654f9f287a239347a536871314ce05203250a843c97482b47e6bb3e85198e4a6a3aa3dc656533ac8ba6c52df944225e27bf29ccf521359159c21cb2459565cee7f39ccba8649613f2b258bc9b098496505b682f8bafda9c77d168b75479eb8327cb21b068214e7a26e7fd2fce55b9452527850a2b1d410355e4b1f0895a61984761aeb55f03bf3daf4c9a34b3027e4da1d53dd94a05313526a200ca0e0c8815af7f3ba3dd9a9e19e27173185dc7d438a2260bf62cda8368571f51168dfe4c8398a9355b78074b729f745d5c81214b0bb6ea63f7973ac5f3f655bb26270b0f3ef8740039547951482454ecde77f04b7b916de0610c7c6c3fb68bd72d388182a37b9b8a94829bc4716cc545cd9703a58e21454a16876bc4175af46ed1b584c704a18c03501fb0b2e8175da41d5c39748609a8431f88eeae0493199ad40afe4131cfd547fd4f916089f53954ab300c538e2f8c8eaceecbf8e3139ba77ea72bec09768141708505cd8fa1aa4a1cf02fe11be52f092803d6582aa0d2e3a6d55b05ffc45abdf9d888f463df6ebea094bf2c0f99bfeb60f828613aa4446b574060d79b0f850f2d744088ecf1079ec0cf3d7d9bc47d532a10a723f86648f18dc8cba26187cb694d158e166fab6dcc675ceaa1788fa60bd730530422202e4bbfc92b527ccfc752fc6021f26535067d088840845f1eb3b5bb71752ed1fb0558df73a88637cc9cd48b47bd7f7e462fefb0653857ead86e480cc75e4b094abfb4a009ebfea247c4aa1b88929786ab57bd26f78145c0cfdfb979eef33554e6c0c11e93e916a190a03386ae054c2c366d693b2f5b27d95fe0e3403dfe29fc1eca00259ec82813dcb069e5b5c6f34ab5cda8ce8a2640b19ca985de3ea787fa9953d4957cf41c5cce19e2ba8dd4efc4e1a31f8bc34505d3b9c88b5a7b00509aaa618767b48a90b94e720f66307f56afc48ac1687e0ec17de039a7e09401710dec26861c3edfc5f0d0f2c0cb33d809ba99bbe8153ca25a020a30377c3bdc05be13baa53812b27cefa01ec0dcfd3397883600312c49f70c16a620dcba437be9e5c22f78aaabd8b5b4b5207c5b5270148e499bcfb68b4dd2869277dc7066556ad08be35ec3175859317e49e352f0141c3858b0a2c3874bd353e0d78dbbfe114d0cfbb2c34aa460a9a13cb00de642760264ed16c2310257a19891d9a8685adbcbb94192f6890e466591a5d731f1b54914902cac555ed9e5b2fb0b9b4a189ee2c40beb93ca26e2bb04a756e664dbbd8b70ff5d410eb78ff94dd0d76478789db3e3a4a3d180d7357fec6326a136fb39cc1fbbe6dbdf744a7dd308477b98bfab31e79c5e2d7ff59cf091387a07213fb3fbd6dc51f44002c586677795dd3c983f723bf2c23a861fbde2e0106f87cc581418b39feecf09347c9f1f14bd028e8dd5f0654a86534872a18703248d9f3e39cc6ae685188888f79e56267b5be13fbe17afae1988522c22474a652383e0eef83e9c3d1d55742509ee65dc03e6b438008639ad471c72bad653b0f7eb5afe1166ae4dd3ffa8b243f5981598c943c02c96289773d389c3e0aba67937c2ade17f0730729b6f56757394447cfe4779839d9781025ee91299434e259679ad4479ea448ec8bb417cca37f32ae08ef7ddd9b557f201496f5f47343e148d59b58c1c4c130e432ece616165d613c4a0302b437bcdd4d9fa42673afc2180769443c42e0a911f1cb712ca360e339cb5aff2ac86206836b4c5110934f6a1c74150c6140e913e0ecfd99b77b58f65cae877f6193dc245ed79c63067902aa50e56faac514b3accb37c5e86ea4e3a22d8d45b00e18de55d63d412cdfc00119fbeb8d606784c2c0b52967c68d80ab273103dfed4046e04854baf4d756d4ed4f2f730643f4dedb98979325975408e386cbe2f4e01d4e2733822c1719b7d1449a5577cd2e04bf04ec4e35761d402e1aafa543bac32e23bd585080dd9be9a5c412620cac6a2ebf5878735affadc8c1b2d94bb8c1d976f38821dc3dc493bc53af0e011720ba5a7e6db70d59e7d43f487fb31bb08709ff2fbbba162ccc4bc521be2e41c8d0d37eeddaea3741e463cea2df159f0d127caae0f895086c65f6644ea58723221564fcbb329e03b0294ea9eb90275f1ab6a80dd22014987cbb7e2d169735dfb83dc3888e958c0e7846419c67fec743f1f947047dd64c614c3f49713ded761a4f165822974c34400703e8fa43234a619794daa764966af85525f672c6944b0c7a2b3c7f218307c0de33802e71adfe238060dca1a0e9121dcca74717f0a731d260290a0f9b3d36f0479b1fbfc3b9244ef9f38b43321d4e33ed345b5eb378a6d43bc2acbba32728d104da5b75abfb4123e7979f4f996265a8e08044ed680b9842bc601c66ea60d236a0726a6d490cee26b02d25301b2881b007d57aa698071c840a11204fb97ea1660add3a034f710ec59f9859c014349ecfaf8bda4efa470143f0891a060b567f18f6587691842","weight":35894013},{"pub":"128d7f811c028fcae6818640926cd19738044dd8ccea32c8d23d27c8bd111a4e98961eeea5255bed3ce47b235904e25f27055ad41f165bf6b905d73865b98eb823a0ff48223b273dd8136ee778c524b48a6a6baf700a8432c20f18256d7ccb2fe261496b560bf53ac06925b029825bda469763233d5fae9b01954ef253d903ef45315bea239f5e866e641cbde35a8f6cacf9ecbdbcfec59e73331d1785cfc9f5ebbe182eed29212bc6edbc54a5927a0844115980bc45a26b1322a887e72f1e56c951f3ec84230c3c28a5837523c0d6dbbab6bad1e9fe93311cad961e3a0e032440770172c3e830f418897222663d18bbab016ca83f1151c15dde9b0942cb611e9d5c8436b1d24e7b81315361af9678c04e9133932211238c4d4bcfd02954a59e5b0f769442fc06a1c3002f9d289d5e8c36392a9a66f8b317b57c1fa6520831f72c76750e5ef64cabe516fd80bb7983a2f2acaa55e285a966ee16b10fcb57d8ba805b5d30e64b507de6a3d3e5d229f7a82bc2aa74b3bdd66d580fff40b6697bbf7db9f77e2efcfac7fb63cede97ce3d8aac6e3c4fb711513c33e85faaa5fde159a3eddda7b6d83936a01ca94cacb0651af42956bb72b552a9d736f085ee157f96e8282757c78e2483e5277ad2f79444d56c0d66d01393347a8cd1f6119c3f41f4eb5ec3e1bf42274eafb556f838cd93768b3b42e6dfab71e788abe67dd5211d6d9c3072bc0b5f86995ae91ebf62fd427f7f94dbd5511abada1928d79e255723d799b4f7621239801fa2ebd6a8fab256fac722ce24cae6f8fee45f927e3c1551f3dd8ce135acbde699904335524771643f3af483aa448d85fd4c785fa818c44fa45a7b82dcd77ed0f3569a3c40a17d19b04a8a0e8e031ef4b809b82e549ec4f5647cca44f5e035887f744c7174273b511370d5aa83e6988e189c3d4ee629718c7fef00e31d774e74ad50151558d18bba445affe9aea4f47e3198aebf8c32b3ee144a09e549842dc5ba45ddc581d6cbdd80bb5a9353e74930c19c6536f9b04eb0f6a7ea70cdab56da1d87dec8be41376b7b927f0ce03e3b3d57f7d1e053c71a6ad8176fd9c87a2694f09cde029d3b371f90d24621a5c0c25e98238b63b5def8056e236c73c64d3345f18f32ec4e5dc9ffe6dec7689805ff6dd82b664c285e1284f3594dc510064c869d252e1dfbaf90d85d1a57f26f2f71f33d129795ae5933120bea9bf286b4b6323f19c13303ccfc8c4c6a272af066b829fa341f3014f7028b35169bddd427ac35ca05fbc495ec3e3dbdb067a29c440e82f0f681ca457f7a6af75b4bef7aecfa734a3ef289f864c68d58b947c2bbceb679f63a7d26496d44d0e77663a00db33a53fc9878820bb9e4aef71b338ef79e82c19d4a7617504951e7c862f8488ae2225ce39089882cd9fcf61b155a368feaae1290b52a219bde04a232dd3fcd74c36bacc29a560cb33e155e6944cf624ae43a7dcff973b0c88e84942dd87f020fee4905cdd4df3fb303a48c231607411e8cb6b7304523cab9de7aa324f5644aec8b7d24e99fa21b735424b76ac1e896dc2dd0e22d3c4733af7522c87b7a7a97827286fd6b92c915b70822e3f767e70b8522b164d16b297bb7b8ef613382ab5de853819426a3d4df0f09187ba6f0f001bff8135823837726ed53ce314629c214d632a802c4f93a18468c7baf25a467369fab2086b2d96867ece320888f457f2408d29913b0c3e942cf334daeab89bff0376bbc6f1f22be933d8f2c2668cd73a01044e5b5799a125df36e264f9591bf5cf349af04f4212558cc689cfa5847d6581d8708e583a866daff7c4e58ea96424176c4071fceb091670b8cae8878e3b561ebc2c61ab16da37f7e12eb672cc6ad4f419cae6ecabafa93611d3a245049277f7da37920a673b80bab13647c94bab11efdc020ad62a2fd3d484f9e7989e16ce3fdcf39d8eba893a4de07147cb21b48b5351cb455b927057014260ee6faacf2c6459644e3211aac42259506f577352c2e809e10a38efe511254702f877cd46abc085148a650287c635415e036beb293f4872876e3c65b18140d75fbe34d59881d2ffa53e43d62af531a289eb16efac946920df9e15644a47578feee4d96a6319b7606ee65cd7be4bd1929b8017addf836b6f689e251d2fb0c3867d148cf4b772bcd4bb3711b67e5b4e2a9f89057aab115bdb6970ba853d98f38a6a903e5c8ab0f82d297a969b1a6e6a39c0fb1559b16923bc1dbd8720dbd036c96c452e6a20d199ea15752423fb4dc5f104275752fbada54d5d17429ef536385e35c410d1218425ab2199fbcc19d145df094f55c71cd319c105a787a584bd7cbb4e2eacc567c4763a084cbb89c4febc2eb9b692274ce55492f10134555dd4bc6b9bde05c39aa3515b873780a46553888e5ef1a4638ce7be4c65205cb93d4cfd227a520db011b879cfadb5bf8e01b0f96d308bc40dcec2228d24767a90ce6f9306a09c450dd09f502ba397bbe075341c253cbf137ff0c74286a4e549cbb81402a93c67c5609ed7bf943ccafb6db2a5930a949e482d6d459761cc312f7b5e9152b04a116cfdaf2e7dca8cc5face63332f8e7c96bed742ce855b39a24a3d9fbc66b3a7428c1343c750ac848dc6d6575bd3258452207beda421c9796e3f4bbc121011670393083046aeb572db80706e18cf6540f6506f27d16478545f4bde5c0855aa85d5decde6a00ea290f40acb894e62723137054955e1ba9550f14a0d8be8b4bf49bae473fafb950d21247a6a49bc3bc41542530733c3b479e0c4f1b82142caa7b062bbd4156e16ec852a658a3bcb97860797592a3ff63789d0fd7e3e9fb612e25940d7c329362504240e4374ebfb52e24cb7139990a691bc579ce7e6e3009cca754522a7c765f8714d0f4f942659328426b36fae0080fce629baa056425f13b46568b1c28ac77d167456370c158a1dd129b651abe59aee79d4801da183f4217047171d91c5a12b354b64af195e1a1e58c8dbfea31d7010b1bd87fc79e491e2718ba0e1fb7e68f8a227497b8b27cca38fee88e9069a337a24bd48e4011179ea844c3f66badf1d87194306192906c465850275a605341983afd0de9a8fa637bfe64f1fd594d73e776594a3917f39db4914ccb5496af51ad796c38ad5fc25aed2a0ba8c6314695cbcaeceb50f5c50b0f4eb817e78afcc8204f2ebf12b43d2781ccf4106223909b9f0a0d5556b3a7fb228cb832742d4b95a60e22c327507936942a1676c12d0d2014fbe2dc7fede0d8dc5fa518807047556e4beeaac387f6bb3808e312f7e4e3f41fc35e8fb9b3b84a3f85c4ec1c32479d4f0bbfbf6ac6f69fda9d3b4c2e2dfa486244eb476b962cfbb8a77d20780329577ef82b8be5e88fc5dcb869dee0c9260325b354ace369366cadec662503c014a736b666f2bbf343618b798ac8b456ace1c36c378779802e866ebe50aaa855a1377853526ce56e149c03c6b3f1344d07b9f2ad03d8f2c47003f6a6543eccacc764f17ea9e33bf2109a64bfd38b8a1a5066a2d5db9b76ed7c612e7d8faabb5a06558c5bcd9a8963550261d5d496ecc5af93f8b6ec0f4b97894e2d06a61e06c2d13083ac1cef91fe92537a4e556580719e789e247eea7a1daececbdcebcc2ebd02f2482b555e7e54edc7f372b6d9824e53e1314820d5de275ac50a2ed270a2857dd6fba158f49daf96edae71af3512d1","weight":1000000},{"pub":"59fc9d5a407e6bb0f188a8388f857cd1e2cef5220318fe35f940b2257257a1009c6deacfafb487822a7dd6b386691681bc03cbaf6c7baad1baeb3b436240fabe75b2c25bc28b751e02b2a031546bb603a0b1a59763e22d7353e146d32b9a6d44b9e0bcd99800fd11a51880d8aa9a5c4e51002fcb02d0a92b3205f235b8f4e04ce0b4cd24d7051ef1db40ae4ce3d15e1246dcfd3e81590ee00dd1d841df9b53ac1d816ec12284f66d360f21b85e5979ffe7b4953f1bd26bd9c7b6b2584ae59bb2454238a066929c62d377f881535c42ae252e1222a101fc2bb2a9464120e47b5632dea7d5b88c99d5223940826950e7c86780091e2c6ea1a2220b8b08a78e2e4c0368c6b761ed87a5708d15eb7fe96b1296b743da128d53ae9cb998b04732298c8c8be74627ce3e237f92736416235fc1d6de8a25a903c067423ae1d1d43d4274debf1a5413d9bc12909cb100f2894c51d5eaabafa546d1e46112e88fa79af5bac6516342556d782bd5e82f321ba35fd85b1b76b6cfd506c97d35e4d20621e288f5c1d5b211fa776e53037a980345ee54937f89f1e89b03ce76bed206d2a59c88fa933762df8570c8a8382c2d5d996cf72c816c450331ca1a426c63d8a702dfd8655e99116f88c081553769597660564461251a67affe9c2ae1e1405ea048a018a8928f5b6bb50c03fcf402b4c21c01a5e5ea2d81ea61e628099a66e9568435e8e47275c35e590430c54e4ba1a1c69d462c2136920a7217bdec7e90847dcc3a501edccad13e3f78c3be1bd36975c6e7ee9d26ee47b38237afbefb1c16ce65a77f9b16be50691f06cd5b583ef948659031d18bf55d11b71611771b07192951470ec5697461ea93f9d6bee2957ef9576f6faf064a746552155b78d36072acdd3ee13fff28bd56721a0d87a8b015e45b481c657038f4fe62287200869ffa8456645030a5eba52a49f95ab894b04993e96b87adde4f8aad371de494e52f326c8d87b0cb07a13b857ac6acfda658feb6c7f2ee00a46721669efd97f56047ae9eae184e669561f42fb6f757fc51633011c3bf7b7112ba593be4ec563f430d3d2bf95607a77127c48ae8ee41b8c887c8bf206019156c5ef983b75f94f89ef62fbd2ed48edd3c33d38afbca99c885de1b4f2c25563e1707fa53c4e2fd72a4ed0ec0d41dc790fe2abfe8bfba2b96f866147b77627d0449f0f98bc4e4a7dea3f14ca820a8a08a0812422c281a107d6fbe4ff78eff67876313de9b25c543e4f647a1e87503c516062db27e4d63a5abad3d5912ed79c0aee26640c308a34d36576334513947f36ab90a4d042eb80fb19b7d4ee128971a2baf04f92b2e0bd01d218edd37d9db0a87d09afc7881eea9a413fc34278c14b8a9f121551f89eee956f2db2e15524c7ef3f562fdf0335063c75a1a9f5fbcbf290cac69cc4fe684d656e0fb925f087db1f5711fd53bfd78d504f202502fe093a073e6cc33291c106519e5740ffd39c3d86c7fe079eaf911cc2b506d7fe46649b25d496607490e5292b5fccb2f98edcd376daeecd114de70835d32365b53f9723d86d4dd72bb911367b82bd34ddc165128a860f7e6916292039716fe01195edb6e4ea9da28507ab5f7644be0e2a2b3d1dd4c27dec95653fbd1368cb14c13212e1ab1cea4ba2675412bad7e846ede0c2dfd9e2d8ea8f6b107326bb621e1c63956bff17472810816fa181b8043b4d5fa71059eec7e875625d49b2bf129be238e39dc0d6a32c99bac7b4db01e383bedf6c587e7ee268ebc967ba1173f8859a75b3758550067d8f4278667d1c98ceeaf851f2612275687d7a1cdb489033621f785006a8c9f9508656aeecf825a4360d676f86644eac60f71d9ab2a9feae2a6c335f66fe2fbd14898feea56423671ce4732c74246d777003bad1af9cc5af7a85dcd6320fec683d7199ebb632bb55a93272170303cbd7c565a1d9be7fc797f7b7a44512f429ff629f27a9aada8132625f07511064ee105c58af8dd7ed22622eff29a02bb676fae7e48994b87051860b11fef05cc677c70f90dca7c7e633f4576e3eda4fbc0994f710545d17178213030b997246b196d08761bd8c55fc57dc21e9a509f42c03e02c9c5ff8f332231f990d0ea5354894eed51e5adb958db8fd08c60e62d969506d73e49e10d4b9fd62c2c8885dcfb4cdbb3b4d2b5063030edcc5732fd01a277f8bd3478cf80677787705a8eda2b56dbdcd33baf3b7e6e6e186d6641f34f54a6770786aca52449821f4120130cd3889ed67c9ab77a52ffab54fa43253d699050842278a618606375ab4ef5da9e0fbbb65c7214706ffd00f6436da9b3e7b94944bc417259820b5b27799cde286f9c7e00afb1ad168f44609208dfe37219e7d90b1f8f767d0a092db3dd32fe589065983799bb82f11c97ffaf5b7617cfb65d3095b29e9e91e2b6089c78a912dfd8b123ed3f9adcdf87da718e8e3ff7b3dc465977751b099357cf0aaea7e5aaa914d04b6880f104bcd887548698f1f2aed74973aab4b811eeb26f974df0906b87baa976303a2d5d6c8e7433a52b33fa0f8c92951bbca8c6d8fbc14ce05ed688700a869aca80467f41fdf7606b82c0a1bc41333798fdfb85892a52533c8095fd8d1b76483f7903983f4bbce7610c1355352a94b0300b34111def39c02218f2bad2c52f1bd8efcf145a1e3989b626c8c986a9d732fbddd7b950af5a0658e7510364221e7bd893492bbeddb4627f7ad625866b24b1fdc6349152bb3ec0d71d847db00a86d09b9f8215d7a67bcb0bd2c9b21982beb90449c09a23a71f0d5d2cb12faec5c0e76f7d5194b043093e228bd7c5070a29fa19053c865dcacfda7b138c935b580489953436be1664b3c9f23fdf5e7111f268a0e37f7b55433df21d5e9786bd78a4e2763b6cb4b706972aab959f2d078de5b5b98227b86023c2127f3cddee66d2daef387ca66ab6685d9c769f36129c9ec76872b7410fa8cb3c7ded401ef914d8ee40cbb61f1da3384fade6ca96edf818f1164aa9adb97a7649108add4d87d388c1da88c5ddc38226c2382ae8857fdf6a07ada031d09e1cf337c6df1d39a3b5f9ccaf089becc96a97167814c6a8dac8badb5b74bf95f7aff5f1ecd346d051dd55861e3acfebe97b97c667066faaa57815d04c2afa0858a00343407e51f292028be0b9cfb9b130e3fa7ead784dd287f1ae32798b1677c9af4827c242b2eafb856f20d8f9d8bec9343d08efd6daea99621c40a1a62aca4aadcc5b47ca1642e84cf20e239b1df0a464eeb62ba8ab8feec3c46309b413d00b0502cf7c18ce356eee9a85fde775d949986dc4716822694635d224f1890d8800988c4c7af6404799058c96bf4d2521155d8930f6359f61792f02d87d3e5e7f1115551a51a63a46e31b47d9a0f08dd2ccafb83526d8617c8389fec9cb071abad2341c8ba4ab4df7a6a308c3300f44b9a1dc60e070226aabfb4272edec0397ecd154aad5511b3010e5673a76ed1d4710c17263737d289678c2a89595e483cbc22fb69da87036303fd0eabac98b6fd42b622aab899f2795278c550a31f5387e23bea317038a818d9c0ee47554bc366d9f48b741f75d82adcffedff4b5163c0dfb1f366a618b1a53d66deca5cb514c0b185fa352ac26059e9e19a0e0f61313ed8981df2d10a112d2ec00094156a7ef2af9947a0e1bfad28e479c1b11d91d0eb9ac209e1b478ddb3c1a8bbafb0da7","weight":1000000}]};

return { CHECKPOINT };
})();

const __cc_light = (() => {
// xchain console · light client: the wallet checks validator signatures itself.
//
// Trust anchor: the epoch-change seal pinned into this copy (app/cc-checkpoint.mjs) and the validator set it names.
// From there the wallet walks forward: every later epoch-change seal must carry votes of > 2/3 of the stake of the set
// before it, and it names the next set. With the current set known, any seal (and so any transfer in it) is checked
// on this computer: seal hash, author signature, and final votes (Ed25519 + ML-DSA-87 each) weighing > 2/3.
//
// A node cannot skip an epoch to make old keys count: inside an epoch every seal is younger than the epoch start +
// epochMs (seal times are signed content), so a seal from a later epoch checked against an older set is caught by its
// time. The verified sets are cached in ~/.xchain/light-<net>.json, so later runs fetch only new epochs.
//
// What this does not prove: that a coin was not spent later than the node admits (ask several nodes for that), and
// anything sealed before the checkpoint.

const { readFileSync, writeFileSync, mkdirSync } = __node_fs;
const { join } = __node_path;
const { hash, canon, verifySig } = __xcrypto;
const { CHECKPOINT } = __cc_checkpoint;

const EPOCH_MS = 6 * 3600_000;   // mainnet rule unless the checkpoint says otherwise (gov can change it: pin a new release)
const KEEP = 400;                        // epochs kept in the cache (100 days)

const sealKey = (s) => hash(canon({ net: s.net, h: s.h, prev: s.prev, time: s.time, xs: s.xs, next: s.next, mint: s.mint }));
const sealBody = (s) => ({ v: s.v, net: s.net, h: s.h, prev: s.prev, r: s.r, proposer: s.proposer, xs: s.xs, next: s.next, mint: s.mint, time: s.time });
const voteDigest = (net, h, r, kind, key) => hash(`xchain/vote|${net}|${h}|${r}|${kind}|${key}`);
const total = (set) => set.reduce((s, v) => s + v.weight, 0);
const quorum = (set) => Math.floor((2 * total(set)) / 3) + 1;
const mintId = (net, h, i, to, ranges) => hash(canon({ kind: 'mint', net, h, i, to, ranges }));

class LightError extends Error {}
const fail = (m) => { throw new LightError(m); };

// A seal and its certificate against a known set. Returns who signed and their weight.
async function checkCert(seal, votes, set, net) {
  if (!seal || seal.net !== net) fail('the seal is from another network');
  if (hash(canon(sealBody(seal))) !== seal.z) fail(`seal #${seal.h}: its hash does not match its content`);
  const w = new Map(set.map((v) => [v.pub, v.weight]));
  if (!w.has(seal.proposer)) fail(`seal #${seal.h}: the author is not a validator of this epoch`);
  if (!(await verifySig(seal.proposer, seal.z, seal.u))) fail(`seal #${seal.h}: the author's signature is invalid`);
  if (!Array.isArray(votes) || !votes.length) fail(`seal #${seal.h}: the node gave no votes (it may keep only recent ones)`);
  const key = sealKey(seal);
  const seen = new Set();
  let weight = 0;
  for (const v of votes) {
    if (v.kind !== 'com' || v.r !== votes[0].r || v.h !== seal.h || v.seal !== key) fail(`seal #${seal.h}: a vote is not a final vote for this seal`);
    if (!w.has(v.voter)) fail(`seal #${seal.h}: a vote from someone who is not a validator of this epoch`);
    if (seen.has(v.voter)) continue;
    if (!(await verifySig(v.voter, voteDigest(net, v.h, v.r, v.kind, v.seal), v.u))) fail(`seal #${seal.h}: a vote signature is invalid`);
    seen.add(v.voter);
    weight += w.get(v.voter);
  }
  if (weight < quorum(set)) fail(`seal #${seal.h}: votes weigh ${weight} of ${total(set)}, more than 2/3 needed`);
  return { key, signers: seen.size, of: set.length, weight, total: total(set), pct: Math.floor((weight / total(set)) * 1000) / 10 };
}

// get(path) → JSON from a node of the pinned network (throws when none answers; a 404 gives { __status: 404 })
function makeLight({ home, net, get }) {
  const file = () => join(home, `light-${net().slice(0, 12)}.json`);
  let st = null;

  function load() {
    if (st && st.net === net()) return st;
    let c = null;
    try { c = JSON.parse(readFileSync(file(), 'utf8')); } catch { /* first run */ }
    // a test network has no pinned checkpoint: XCHAIN_LIGHT_TOFU=1 takes the node's one on first use (see init())
    const pinned = CHECKPOINT && CHECKPOINT.net === net() ? CHECKPOINT : c?.tofu && c.net === net() ? c.tofu : null;
    if (!pinned) return (st = null);
    // the cache counts only if it starts at (or after) the pinned seal of this copy
    if (!c || c.net !== net() || !Array.isArray(c.epochs) || !c.epochs.length || c.epochs[c.epochs.length - 1].h < pinned.h) {
      c = { net: net(), from: pinned.h, tofu: c?.tofu, epochMs: pinned.epochMs ?? EPOCH_MS, epochs: [{ h: pinned.h, key: pinned.seal, time: pinned.time, set: pinned.set }] };
    }
    return (st = c);
  }
  function save() {
    st.epochs = st.epochs.slice(-KEEP);
    try { mkdirSync(home, { recursive: true }); writeFileSync(file(), JSON.stringify(st)); } catch { /* read-only: works without the cache */ }
  }
  const available = () => Boolean(load());
  const epochMs = () => load()?.epochMs ?? (CHECKPOINT?.net === net() ? CHECKPOINT.epochMs : null) ?? EPOCH_MS;
  // Test networks only: trust the node's checkpoint on first use (never for a network with a pinned one).
  async function init() {
    if (load() || process.env.XCHAIN_LIGHT_TOFU !== '1') return available();
    const cp = await get('/checkpoint');
    if (!cp?.set || cp.cert === undefined) return false;
    const v = await get('/validators').catch(() => ({}));
    const ms = Number.isSafeInteger(v.epochMs) && v.epochMs > 0 ? v.epochMs : EPOCH_MS;
    st = { net: net(), from: cp.h, epochMs: ms, tofu: { net: net(), h: cp.h, seal: cp.seal, time: cp.time, set: cp.set, epochMs: ms }, epochs: [{ h: cp.h, key: cp.seal, time: cp.time, set: cp.set }] };
    save();
    return true;
  }
  const last = () => load()?.epochs.at(-1) ?? null;

  // The set for height h: the newest verified epoch seal below h.
  function epochFor(h) {
    const es = load()?.epochs ?? [];
    let e = null;
    for (const x of es) if (x.h < h) e = x;
    return e;
  }

  // Walk the epoch seals forward from the last verified one. onStep(h) for progress.
  async function sync(onStep = () => {}) {
    await init();
    if (!load()) fail('this copy has no checkpoint for this network');
    for (let guard = 0; guard < 200; guard++) {
      const from = last();
      const r = await get(`/epochs?after=${from.h}`);
      if (r.__status === 404) fail('the node does not serve certificates yet (it needs an update)');
      const list = r.epochs ?? [];
      for (const e of list) {
        const cur = last();
        const s = e.seal;
        if (!s || s.next === null || !(s.h > cur.h)) fail('the node gave epoch seals out of order');
        if (s.time < cur.time + epochMs()) fail(`seal #${s.h} closes an epoch too early — not a valid epoch change`);
        // The seal just before it must still be in the old epoch: if the node hid an epoch change, that seal is
        // younger than the old epoch allows (its time is signed content).
        if (s.h - 1 > cur.h) {
          const p = await get(`/cert/${s.h - 1}`);
          if (p.__status === 404) fail(`no certificate for seal #${s.h - 1}`);
          await checkCert(p.seal, p.votes, cur.set, net());
          if (p.seal.next !== null || p.seal.time >= cur.time + epochMs()) fail(`an epoch change before seal #${s.h} is missing — the node hid it`);
        }
        await checkCert(s, e.votes, cur.set, net());
        st.epochs.push({ h: s.h, key: sealKey(s), time: s.time, set: s.next });
        onStep(s.h);
      }
      save();
      if (!r.more) return { epoch: last(), height: r.height, walked: st.epochs.length };
    }
    fail('too many epochs in one go');
  }

  // Check one seal against the verified sets. The wallet must have synced up to it.
  async function seal(h) {
    await init();
    if (!load()) fail('this copy has no checkpoint for this network');
    const pin = load().epochs[0];
    if (h <= pin.h) return { old: true, h, note: `sealed before the checkpoint #${pin.h} — only cross-checked by nodes` };
    const c = await get(`/cert/${h}`);
    if (c.__status === 404) fail(`no seal #${h} on this node`);
    let e = epochFor(h);
    // past the verified sets (a newer epoch the cache does not have yet): walk forward first
    if (c.seal.time >= e.time + epochMs()) { await sync(); e = epochFor(h); }
    const closes = c.seal.next !== null;
    if (closes ? !load().epochs.some((x) => x.h === h && x.key === sealKey(c.seal)) : c.seal.time >= e.time + epochMs()) {
      fail(`seal #${h} does not fit the validator sets this node shows — an epoch change is missing`);
    }
    const r = await checkCert(c.seal, c.votes, e.set, net());
    return { ...r, h, seal: c.seal, epochH: e.h };
  }

  // Check that action id is inside a seal certified by the validators.
  async function action(id) {
    const x = await get(`/x/${id}`);
    if (x.state !== 'final' || !x.h) return { final: false, state: x.state ?? 'unknown' };
    const r = await seal(x.h);
    if (r.old) return { final: true, ...r };
    if (!r.seal.xs.includes(id)) fail(`the node says seal #${x.h}, but that seal does not contain ${id.slice(0, 12)}…`);
    return { final: true, ...r };
  }

  // A reward: the seal must mint exactly these units to this address.
  async function reward(parent, h, to, ranges) {
    const r = await seal(h);
    if (r.old) return r;
    const i = r.seal.mint.outs.findIndex((o, k) => mintId(net(), h, k, o.to, o.ranges) === parent);
    if (i < 0 || r.seal.mint.outs[i].to !== to) fail(`reward for seal #${h} is not in that seal`);
    return r;
  }

  return { available, init, sync, seal, action, reward, last, checkpoint: () => load()?.epochs[0] ?? null };
}

return { EPOCH_MS, LightError, checkCert, makeLight };
})();

// xchain — the console wallet. Works with ANY xchain node, needs no website.
//
//   xchain                 the command center: full screen, live system + network panels, a real command terminal
//   xchain menu            the classic arrow-key screens (simple mode)
//   xchain expert          a command prompt with Tab completion (expert mode)
//   xchain <command> …     one command and exit (scripts):  xchain send @bob 2.5 --hold 30s
//
// Keys live only on this computer (~/.xchain, encrypted with your password). Nodes: a built-in list, then any you
// add (xchain node add https://…); if one does not answer, the next one is used. Zero dependencies: Node.js 18+.

const { Account, XChain, formatXPC, parseXPC, UNIT, isAddress } = __xchain;
const { verifySig, canon, hash, Keypair, randomBytes, wordlist } = __xcrypto;
const { commandCenter, menuScreen } = __cc_ui;
const { LOGO_ART, paintRow } = __cc_intro;
const { makeTrust, doctor, MAINNET } = __cc_trust;
const { makeLight, LightError } = __cc_light;
const { extraCommands, HELP2, CMDS2, SUB2, isReadOnly } = __cc_cmds;

const VERSION = '1.3.0';
const HERE = dirname(fileURLToPath(import.meta.url));
const HOME = process.env.XCHAIN_HOME || join(homedir(), '.xchain');
const CFG_FILE = join(HOME, 'config.json');
const DEFAULT_NODES = ['https://node.xchaincorex.com'];
// The release public key (the same one nodes trust for updates). tools/pack-cli.mjs writes it in; null in a source checkout.
const RELEASE_PUB = "365d7f7473f011ce16aa470cf6be694dd47cc49df4d9766ebe6e855a475f9c2ce20e747cff54d3a7bdf4c5e45f58b50b33280b9ad65d829178edde0de58c9dc5479df71a822d01353731e349c6f1e4838b33d3e8da94b733235f3be12e8be4ee87968f5a0592ff23d2fdd1939f8fd2386ab4db6f44ee8c83229fdeb9705f0ea96da2b599f5a61b8e1a72710a9723046dfeba8db705c0cd28fb01f15504af607f218341766c2e2693c3faf6e86a2e7170a161815d1ac92063e895835143fc26b00d90b85f7c4726489eb30f1ad29be1958d16e2b8019fba1010dd5bdd436298e3b9885fb57ccca5afb126cc487801c9e232cb6baf0cae58c5c9683ec2cc6c579a5c619f06b47dd69a7f892c052708379c9b41c4a7cbe9e051c1335ef95d7241d96b6171b5d8596dc3b69833b6752d2c7178d0dd4b3b286db191b832c31f1bcfd691a0da9d2319a6237779c293fd346831eedfa0afa077fec082b913aa9c4dd0678d7a20f5c460651daf85e20413aace0315ceca4267d6dd3022cb1db9e8e40e1a285fe72471d207b2db7252dc8479a09f10475c1483c5496e35af0ee35c1397ad3e360c061132c21e9dc4cfdd71fcbe63be0133c58d6de68e8f2c899c16fc920cef3125d5e7f689461140da97eed9ade23f17d87dc9bb4277c46ecc8d0b9cb3014c8a5c7030e2b3f6a5faa6a216200bcbf88d816a7094c336cf6455166c7644b2463b0f34e4e514d7546e248ab725713052c02d457d57cce843857d225967368ea2536c5322112e911a327d832e84623e81b9ff0f35aba8a6f0077b8b5b9cfdf3da9b29af0e8a0df0a62ff8d82f6f709d40cb793f9ef2049c516149e0ec6b04506c17fed7577781464de4bb5e9814c92b5f801b7598818cf57219e0a1be20a7a226d9f89251e44f976ef9452402f11ee20ae9464085dcd2228984d500cc020494a7efb1d9ccffa6ab600f12c636c9df24addfd808b49abcfde9c4375806ce5cf2a30fe455bde61d5ed3e0f095288e7ef5d3bf8f454ebab269d36d31462014c18bd6b97d782e907c8bd86e6c38ca1ee66d9f7f8f68daa8ae79b17806e6d7c6e368e81917d75fae11287853426cbc3ec0763769d4218a0a3a75edafafeb113155e86dcf31d48488dbf882ec0c9b3221e2fd946983d1a0a44a653a000cbf7ed5b0986a46b12087163bac3395803aef85ad8780f4691aa295deba5588e7ab6325a4a018b429b47f7d94b4ae1022d9f6a0150b8cb4b3f46746acd96196c36c751a3e2dc54f141ccc1ab322b63f62b6817de46900700d6046475b4b9116205012a5c86b6390be677f999d9e746d10e9d71cd1b56831046524484b9161a8d2d93263d8c4ad0d23394c7603e5e0fecb98e71b23532cc70320607f846f7c1258aa8a9a1337f4495d18a2a54e55ce667ac33677662d0aa2b75153af868db60e7a5984df509d71b11e4d2a2963818ff90a98edebb05b69760410b678dd6f3212f4623010bf8b05d0d1050d20be76737d30bccdf16d0a186381a9f4a1b4537fc1d34a60683a71e9811d6077ba373963e3c70e7918d67617be67aafd57544a9abfc3f8256eb2e3fd60218593303ea936a12f3e1a9096ecb33cb1d1ffdf225fce22d6f3952fe5a31fd38b631e4c8aa59435661970405079bb922cba3d4c9cb979a24eced5bae2ee19aba7f36b21099df8786a324a4853385230efb46183abdf85f982cad05866380c045bfe0a5af7e6616ccc9da447934c5f39fe89771b5023ce36d7c552fa6199ee260a473b35a2837c10e4e7d1244b4acd379cf27b1feb307fe30bea949fbba0ffa80098f3ca5e510d1fc633e510078a60fed98edfaa5eecc3b66ab14040b73e40b76147afe952f0990ae7cba4e2f9cc395dc68b7734fd5f95ad5d6d5f451954f2b28652b706ffca42f21ba41df0614675d311e90f87bc39b8aa4a259f93955d9817a61fe89519c28d70e007b36011920ee2d8393611a0816d569f4c5cee8ec8bbc89beb847ac45e575be297b2a5bc3caa10ce0cd4ee6ce2bac260ad0a67d8f1cddab418fb3bcc51a18b6747ad9fa5d4d0a7dd50725505bd22e3207affcf3533cbb1b647dd81638bbc2bf710761b58b6a1d02f328110e50c1ee0f29164e1ed1f92a798601c3cba0db16f83038127a6d456de2ad7e277bdfc8138ea20e634271d10ae411c412d16897dcf3744bbaa0fed5dfd61fdb5abe9ba40cb35a4ed34fdf7769834af178bf36a15da5dd4e3f176e138ad896179c4346f0ba7232d048cd890173af0d3ea0664b81a98fe62a3c64647b06621a1bbac3b05ee8863ea7d3b3efa8133a917bca6aa1edb32de8f479fd223efea7fc951160cd3def82d50120ce6e4b9acfe50cbce35ca8cf3966691b8e54464af1e3269abc6f632236317257bf4c0c869ebfad8d04f667f448ea3b04634f5fb197a7346f17c78ec2a4d0cc1c5e81e47070979ccb4a5607bcc5706d8a3e94b073b21a559804ddd3ad72412275eecd11066acd9d34b4eb01bc384e883f1b893b40c28654fae5c34d40c284c1b411be1e234902844798aa03364d587548edc034a5f84407f32f27a6fe8397f47ff8e83c4e0e05825e6ef0f4780137bde36b96a578c73527168d651fa127f2ee2016f7feb68c02860076561670b4a2049aa61ceff2f3f1d173fe36123e13e508e2640f5d8fba643fe86a6df8001543dc89af5684666b96b77a614d753c472cc7750e7e2143bdf6c1ac140b28b773ae5be9480be45cdade42de58fe95aa5886b4010ac7df79ded7b79397ce799b63a67d36abc320cf5ee639a406e2fcaae1d88fd5aec824840f0ec30c4dbcc21edbaa97e922897422a729bb6cfa43988fbb48a2edd8481bdbd8c48ba3dd3f75ea8f4c8d2b807f53a07aa18e8b9adf7b830625597efd82a00c8c49a7d21818bd70bc8d283c9305ba75f39204671e2b7971671bd15366de8ddeef593b1939775cd87b04cf59659b44a752b7b923819a486b372d2530bbc2c02df3f0891377f1408f708973603ce35ea652cc29f506ee9675e484bde36e34eeaec6607e91262df204ffefd6756b87cc30f328d317f14e0c879108f6b60a88974b16f6891e3a5def7afd74f8ecf2cfb9ec723896acb7f866b6bf7022c74e2b9a615dcba924e8be656e064b6ca150bdb1cb60b696302783e320b4330fb6894bfa2a65774451d523d497bfb2a90c1647f6c59086a2f559eb2f4a0e67ce084c787429b9d0db8cb03d671836e88576b80e9863efeea8fff24972f03b471087744ffefd34023c4c4c28d37a4072da999f8d4075a4f7a212b5c663ac4a4002cdbec81d2f89df63aaf2e89a2db432b82d960f7a8a228294a530f705299f99795e52b403378ff3d39d5238c8e19772db6ca4b352613ad30a0d71d8fbe6e29b35ffaa36d5c6c5b518324940ca3a5572b881763aaf2e2a5f7cf7cab4705384bf22d44b008b77e66e7151722ec62764afc1a38473947262d4f6a340386d0181fa98ddb7f9ee15a968732d700792883a7080f5c99b6979df2c28af6e934388a571d8b257ff6c4a05ca833be428f40b5b64a6302ba72e581585a661dd07d559492381df2c24b7188f7e32894d489c1379a2ce72652809f291ea06f3323d28afa6c25050e395652b0b7a11aaa935b87b685562c32f6eb85c38eea563b207c7f58fe60dae6b503818e10964a12647f5005a3fbde33790222a8a07ec3f02ad6d9bf7c53ec43490a";
// The key handovers known when this copy was packed (src/release.mjs: the old key and the new key both sign "old → new").
const RELEASE_HANDOVERS = [];

// Today's release key: follow the handovers from the first key (pinned ones and those the manifest carries).
async function todayReleaseKey(chain) {
  const next = new Map();
  for (const h of [...RELEASE_HANDOVERS, ...(Array.isArray(chain) ? chain.slice(0, 16) : [])]) {
    if (!h || h.kind !== 'xchain/key-handover' || h.v !== 1 || typeof h.from !== 'string' || typeof h.to !== 'string' || h.from === h.to || !Number.isSafeInteger(h.at)) continue;
    if (Object.keys(h).filter((k) => k !== 'u' && k !== 'w').sort().join(',') !== 'at,from,kind,to,v') continue;
    const z = hash('xchain/key-handover/v1|' + canon({ kind: h.kind, v: h.v, from: h.from, to: h.to, at: h.at }));
    if (!(await verifySig(h.from, z, h.u)) || !(await verifySig(h.to, z, h.w))) continue;
    if (next.has(h.from) && next.get(h.from) !== h.to) throw new Error('two different handovers from one release key: it may be stolen, do not trust this release');
    next.set(h.from, h.to);
  }
  let pub = RELEASE_PUB;
  const seen = new Set([pub]);
  for (let i = 0; i < 16 && next.has(pub); i++) { pub = next.get(pub); if (seen.has(pub)) throw new Error('the key handovers go round in a circle'); seen.add(pub); }
  return pub;
}

// xchain verify <file> <manifest.json>: is this copy the one the release key signed? Works offline, needs no wallet.
async function verifyCopy(file, manifestFile) {
  if (!file || !manifestFile) throw new Error('usage: xchain verify <xchain.mjs> <xchain-cli.json>');
  if (!RELEASE_PUB) throw new Error('this copy has no release key built in (a source checkout): verify with a packed copy');
  const m = JSON.parse(readFileSync(manifestFile, 'utf8'));
  const body = { kind: m.kind, v: m.v, build: m.build, sha384: m.sha384, size: m.size, published: m.published, notes: m.notes };
  if (m.kind !== 'xchain/cli-release' || m.v !== 1) throw new Error('this is not an xchain console release manifest');
  if (!(await verifySig(await todayReleaseKey(m.chain), hash('xchain/release/v1|' + canon(body)), m.u))) throw new Error('the signature is NOT valid: do not use this manifest');
  const bytes = readFileSync(file);
  const sha = createHash('sha384').update(bytes).digest('hex');
  if (sha !== m.sha384 || bytes.length !== m.size) throw new Error(`the file does NOT match the signed release (SHA-384 ${sha.slice(0, 16)}…): someone changed it`);
  out(`${K.green('✓')} genuine: build ${m.build}, signed ${new Date(m.published).toISOString().slice(0, 10)}${m.notes ? ` — ${m.notes}` : ''}
  SHA-384 ${sha}`);
}

// ───────────── look ─────────────
const tty = process.stdout.isTTY && !process.env.NO_COLOR;
const esc = (c) => (s) => (tty ? `\x1b[${c}m${s}\x1b[0m` : String(s));
// black and white only: white = important, greys = the rest, inverse = chosen
const K = { dim: esc('2'), b: esc('1;38;5;231'), cyan: esc('38;5;252'), green: esc('1;38;5;231'), red: esc('1;38;5;231'), yellow: esc('38;5;252'), mag: esc('38;5;252'), inv: esc('7'), acc: esc('1;38;5;231'), soft: esc('38;5;245') };
const FR = esc('38;5;242');                     // window frames
const SEL = esc('48;5;231;38;5;16;1');          // the chosen row: white bar, black text
const G3 = esc('38;5;238');
const grad = (s) => K.b(s);
const pill = (text, ok) => (ok ? SEL : esc('48;5;238;38;5;231;1'))(` ${text} `);
// A window: title tab on the top line; active → white frame. lines are cut to fit.
function win(title, lines, w, h, { active = false, right = '' } = {}) {
  const F = active ? K.b : FR, inner = w - 2;
  const t = ` ${active ? SEL(` ${title} `) : K.b(title)} `;
  const top = F('┌─') + t + F('─'.repeat(Math.max(0, inner - 1 - vlen(t) - (right ? vlen(right) + 2 : 0)))) + (right ? ` ${right} ` : '') + F('┐');
  const body = Array.from({ length: Math.max(0, h - 2) }, (_, i) => F('│') + ' ' + pad(cut2(lines[i] ?? '', inner - 2), inner - 2) + ' ' + F('│'));
  return [top, ...body, F('└' + '─'.repeat(inner) + '┘')];
}
const sideBySide = (...ws) => ws[0].map((_, i) => ws.map((x) => x[i] ?? '').join(' '));
const statusBar = (w, left, right = '') => { const r = right ? cut(right, Math.max(0, w - vlen(left) - 6)) : ''; return SEL(pad(` ${left}`, w - vlen(r) - 1) + r + ' '); };

// Start-up: real checks, one line each, no animation. A failed crypto self-test stops the app.
async function selfTest() {
  const t = Date.now(), kp = await Keypair.fromEntropy(randomBytes(32)), z = hash('xchain/self-test/' + t);
  const u = await kp.sign(z);
  if (!(await verifySig(kp.pub, z, u))) throw new Error('signature self-test FAILED');
  if (await verifySig(kp.pub, hash('other'), u)) throw new Error('a wrong signature passed');
  return `ML-DSA-87 + Ed25519 sign/verify · ${Date.now() - t} ms`;
}
async function startUp() {
  out(`${K.b('xchain')} ${K.soft(VERSION)}`);
  out(`  ${K.green('✓')} ${pad('keys', 8)} ${HOME.replace(homedir(), '~').replace(/\\/g, '/')} · ${existsSync(CFG_FILE) ? `${cfg.wallets.length} wallet${cfg.wallets.length === 1 ? '' : 's'}` : 'first start'}`);
  try { out(`  ${K.green('✓')} ${pad('crypto', 8)} ${await selfTest()}`); } catch (e) { throw new Error(`crypto self-test: ${e.message} — do not use this copy`); }
  const s = await trust.survey({ fresh: true });
  out(netLine(s));
  useGoodNodes();
  if (s.good.length) out(await chainLine(s));
}
// The tip seal checked here: validator sets walked from the checkpoint, then the tip's certificate.
async function chainLine(s) {
  const tip = Math.max(...s.good.map((r) => r.height));
  try {
    if (!(await light.init())) return `  ${K.soft('·')} ${pad('chain', 8)} ${K.soft('no checkpoint for this network: signatures are not checked here')}`;
    const t0 = Date.now();
    await light.sync();
    const r = await light.seal(tip);
    return `  ${K.green('✓')} ${pad('chain', 8)} ${r.old ? K.soft(r.note) : `tip #${tip.toLocaleString('en-US')} signed by ${r.signers}/${r.of} validators · ${r.pct}% of stake`} ${K.soft(`· sets verified from #${light.checkpoint().h.toLocaleString('en-US')} · ${Date.now() - t0} ms`)}`;
  } catch (e) { return `  ${/needs an update/.test(e.message) ? K.yellow('!') : K.red('✗')} ${pad('chain', 8)} ${e.message}`; }
}
// One line about the network: pinned id, the best node, agreement, warnings.
function netLine(s) {
  const tag = s.expected ? `${s.expected === MAINNET ? 'mainnet' : 'net ' + s.expected.slice(0, 8) + '…'} pinned` : 'no network yet';
  if (!s.good.length) return `  ${K.red('✗')} ${pad('network', 8)} ${tag} · no node of this network answered${s.rows.some((r) => r.ok && !r.netOk) ? ' (some answered from ANOTHER network — ignored)' : ''}`;
  const best = [...s.synced].sort((a, b) => a.ms - b.ms)[0];
  const wrong = s.rows.filter((r) => r.ok && !r.netOk).length;
  const agree = s.good.length === 1 ? K.soft('1 node · add another to cross-check') : `${s.synced.length}/${s.good.length} nodes in sync`;
  return `  ${K.green('✓')} ${pad('network', 8)} ${tag} · ${trust.host(best.n)} seal #${best.height.toLocaleString('en-US')} · ${best.ms} ms · ${agree}${wrong ? K.red(` · ${wrong} node(s) on another network ignored`) : ''}`;
}
const strip = (s) => String(s).replace(/\x1b\[[0-9;]*m/g, '');
const vlen = (s) => [...strip(s)].length;
const pad = (s, n) => s + ' '.repeat(Math.max(0, n - vlen(s)));
const padL = (s, n) => ' '.repeat(Math.max(0, n - vlen(s))) + s;
const cut = (s, n) => ([...String(s)].length > n ? [...String(s)].slice(0, n - 1).join('') + '…' : String(s));
const W = () => Math.max(64, Math.min((process.stdout.columns || 80) - 1, 110));
const xpc = (u) => formatXPC(u, { ticker: false });
const shortA = (a) => (a ? `${a.slice(0, 8)}…${a.slice(-4)}` : '—');
const ago = (t) => { const s = Math.max(0, (Date.now() - t) / 1000); return s < 60 ? `${Math.round(s)}s` : s < 3600 ? `${Math.round(s / 60)}m` : s < 86400 ? `${Math.round(s / 3600)}h` : `${Math.round(s / 86400)}d`; };
const clear = () => { if (tty) process.stdout.write('\x1b[2J\x1b[3J\x1b[H'); };
// The command center catches command output into its terminal panel; otherwise it goes to stdout.
let sink = null;
const out = (s = '') => (sink ? sink.line(String(s)) : process.stdout.write(s + '\n'));

// A box: top title on the left, tag on the right, rows inside, a hint line at the bottom.
function box(rows, { title = '', tag = '', hint = '', w = W() } = {}) {
  const inner = w - 2;
  const t = ` ${SEL(` ${title} `)} `;
  const lines = [FR('┌─') + t + FR('─'.repeat(Math.max(0, inner - 1 - vlen(t) - (tag ? vlen(tag) + 2 : 0)))) + (tag ? ` ${tag} ` : '') + FR('┐')];
  for (const r of rows) {
    if (r === '---') { lines.push(FR('├' + '─'.repeat(inner) + '┤')); continue; }
    if (Array.isArray(r) && r[0] === '--') { const x = ` ${r[1]} `; lines.push(FR('├─') + K.b(x) + FR('─'.repeat(Math.max(0, inner - 1 - vlen(x))) + '┤')); continue; }
    lines.push(FR('│') + ' ' + pad(cut2(r, inner - 2), inner - 2) + ' ' + FR('│'));
  }
  lines.push(FR('└' + '─'.repeat(inner) + '┘'));
  if (hint) lines.push(statusBar(w, hint));
  return lines.join('\n');
}
const cut2 = (s, n) => (vlen(s) <= n ? s : cut(strip(s), n));
const LOGO = () => LOGO_ART.map((l) => (tty ? paintRow(l) + '[0m' : l));
const TAG = ['', K.soft(`wallet · v${VERSION}`), '', K.soft('signatures'), K.soft('ML-DSA-87 + Ed25519')];
const bar = (part, whole, n = 28) => { const k = whole > 0 ? Math.round((part / whole) * n) : 0; return K.b('█'.repeat(k)) + G3('█'.repeat(Math.max(0, n - k))); };

// ───────────── input ─────────────
let rawOn = false;
function setRaw(on) { if (process.stdin.isTTY && rawOn !== on) { process.stdin.setRawMode(on); rawOn = on; } }
let kp = false;
const keys = () => { if (!kp) { emitKeypressEvents(process.stdin); kp = true; } };
const key = () => new Promise((res) => { keys(); setRaw(true); process.stdin.resume(); process.stdin.once('keypress', (s, k) => { if (k?.ctrl && k.name === 'c') { setRaw(false); out(); process.exit(0); } res(k ?? { name: s, sequence: s }); }); });

// Arrow-key menu. items: [{ label, hint?, value, note? }]. Returns value or null (Esc / q).
async function menu(render, items, { start = 0, hotkeys = {} } = {}) {
  let i = start;
  for (;;) {
    clear();
    const lw = Math.max(16, ...items.map((it) => vlen(it.label))) + 2;
    render(items.map((it, j) => {
      const n = j < 9 ? String(j + 1) : ' ';
      const body = `${it.icon ? it.icon + '  ' : ''}${pad(it.label, lw)}`;
      return (j === i ? SEL(` ${n}  ${body}▸`) : ` ${K.soft(n)}  ${body} `) + (it.note ? ' ' + K.soft(it.note) : '');
    }), i);
    const k = await key();
    if (k.name === 'up' || k.name === 'k') i = (i - 1 + items.length) % items.length;
    else if (k.name === 'down' || k.name === 'j' || k.name === 'tab') i = (i + 1) % items.length;
    else if (k.name === 'return') return items[i].value;
    else if (k.name === 'escape' || k.name === 'q' || k.name === 'backspace') return null;
    else if (hotkeys[k.name] !== undefined) return hotkeys[k.name];
    else { const n = Number(k.sequence); if (n >= 1 && n <= items.length) return items[n - 1].value; }
  }
}

// One line of text. hidden: shows • for each character.
// One input line. It never wraps: past the terminal width only the tail is shown, so a redraw always
// clears the whole line. words: N — a recovery-word prompt: the words are not shown (a count and the
// word being typed instead), and Enter (also a line break inside a paste) only submits once N words are
// in; before that it counts as a space.
// The system clipboard as text ('' when it cannot be read). Ctrl+V reaches a raw-mode terminal as a key on
// some Windows consoles instead of as pasted text, so ask() reads the clipboard itself.
function clipboard() {
  const tries = process.platform === 'win32' ? [['powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', 'Get-Clipboard -Raw']]]
    : process.platform === 'darwin' ? [['pbpaste', []]] : [['wl-paste', ['-n']], ['xclip', ['-o', '-selection', 'clipboard']], ['xsel', ['-ob']]];
  for (const [cmd, args] of tries) { try { return execFileSync(cmd, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 5000 }); } catch { /* next */ } }
  return '';
}
function clearClipboard() {
  const tries = process.platform === 'win32' ? [['powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', 'Set-Clipboard -Value $null']]]
    : process.platform === 'darwin' ? [['pbcopy', [], '']] : [['wl-copy', ['--clear']], ['xclip', ['-selection', 'clipboard', '/dev/null']]];
  for (const [cmd, args] of tries) { try { execFileSync(cmd, args, { input: '', stdio: ['pipe', 'ignore', 'ignore'], timeout: 5000 }); return true; } catch { /* next */ } }
  return false;
}
// Recovery words in any pasted text: every xchain word is 5 letters, consonant-vowel-consonant-vowel-consonant,
// so numbering ("1.", "12)"), headings and other text around them drop out. Tokens of another shape are kept
// only when nothing word-shaped is there at all (then the decoder reports them). Word-shaped tokens that are not
// in the list are kept too (a typo the decoder can fix), unless exactly 24 list words are there.
const WORD_SHAPE = /^[bdfgklmnprstvz][aeiou][bdfgklmnprstvz][aeiou][bdfgklmnprstvz]$/;
let WORDSET = null;
const pickWords = (text) => {
  WORDSET ??= new Set(wordlist());
  const t = String(text).toLowerCase().split(/[^a-z]+/).filter(Boolean);
  const shaped = t.filter((x) => WORD_SHAPE.test(x)), real = t.filter((x) => WORDSET.has(x));
  if (shaped.length > 24 && real.length === 24) return real; // a stray English word of the same shape ("paper")
  if (real.length === 48 && real.slice(0, 24).join(' ') === real.slice(24).join(' ')) return real.slice(0, 24); // pasted twice
  return shaped.length ? shaped : t;
};
function ask(q, { hidden = false, def = '', words = 0 } = {}) {
  return new Promise((res) => {
    keys(); setRaw(true); process.stdin.resume();
    let buf = '', wiped = false, timer = null;
    const nWords = () => (words ? pickWords(buf).length : buf.trim().split(/\s+/).filter(Boolean).length);
    const view = () => {
      if (hidden) return K.soft('•'.repeat(buf.length));
      if (words) {
        const last = /\s$/.test(buf) ? '' : buf.trim().split(/\s+/).pop() || '';
        return `${K.soft(`[${nWords()}/${words}]`)} ${'•'.repeat(last.length)}`;
      }
      return buf;
    };
    const show = () => {
      const lead = `  › ${q} `;
      const room = Math.max(10, (process.stdout.columns || 80) - lead.length - 2);
      let v = view();
      const plain = v.replace(/\x1b\[[0-9;]*m/g, '');
      if (plain.length > room) v = '…' + plain.slice(plain.length - room + 1);
      process.stdout.write(`\r\x1b[2K  ${K.acc('›')} ${q} ${v}${!buf && def ? K.soft(def) : ''}`);
    };
    show();
    const done = (v) => { clearTimeout(timer); process.stdin.off('keypress', on); out(); if (wiped) out(`  ${K.soft('the clipboard was cleared so the words do not stay in it')}`); res(v); };
    const on = (str, k) => {
      if (k?.ctrl && k.name === 'c') { setRaw(false); out(); process.exit(0); }
      if (k?.name === 'escape') return done(null);
      if (k?.name === 'return' || k?.name === 'enter') {
        if (words && buf.trim() && nWords() < words) { if (!/\s$/.test(buf)) buf += ' '; show(); return; }
        return done(words ? pickWords(buf).join(' ') : buf || def);
      }
      if (k?.ctrl && k.name === 'v') {
        const t = clipboard();
        if (t) {
          buf = words ? pickWords(`${buf} ${t}`).join(' ') + ' ' : buf + t.replace(/[\r\n]+/g, ' ').trim();
          if (words && clearClipboard()) wiped = true;
          if (words && nWords() === words) { show(); return done(buf); }
        }
        show(); return;
      }
      if (k?.ctrl && k.name === 'u') { buf = ''; show(); return; }
      if (k?.name === 'backspace') buf = buf.slice(0, -1);
      else if (str && !k?.ctrl && !k?.meta && str >= ' ') buf += words ? str.replace(/[\r\n\t]+/g, ' ') : str;
      show();
      clearTimeout(timer);
      if (words) { WORDSET ??= new Set(wordlist()); const w = pickWords(buf); if (w.length === words && w.every((x) => WORDSET.has(x))) timer = setTimeout(() => done(w.join(' ')), 300); }
    };
    process.stdin.on('keypress', on);
  });
}
const pause = async (msg = 'press any key') => { out(`\n  ${K.soft(msg)}`); await key(); };
async function yesNo(q) { out(`  ${q} ${K.soft('[y/n]')}`); for (;;) { const k = await key(); if (k.name === 'y') return true; if (k.name === 'n' || k.name === 'escape') return false; } }

// ───────────── storage ─────────────
function loadCfg() {
  try { return { nodes: DEFAULT_NODES, wallets: [], current: null, ...JSON.parse(readFileSync(CFG_FILE, 'utf8')) }; } catch { return { nodes: DEFAULT_NODES, wallets: [], current: null }; }
}
function saveCfg(c) { mkdirSync(HOME, { recursive: true }); writeFileSync(CFG_FILE, JSON.stringify(c, null, 1)); }
const walletFile = (name) => join(HOME, 'wallets', `${name}.json`);
function saveWallet(name, blob) {
  mkdirSync(join(HOME, 'wallets'), { recursive: true });
  // readable by its owner only, and written whole: a power cut leaves the old file or the new one, never half a wallet
  const tmp = `${walletFile(name)}.${process.pid}.new`;
  rmSync(tmp, { force: true });
  writeFileSync(tmp, JSON.stringify(blob), { mode: 0o600, flag: 'wx', flush: true });
  renameSync(tmp, walletFile(name));
}

let cfg = loadCfg();
// Spare nodes: public APIs the network told us about (GET /nodes). Asked only after every node you set has failed,
// so the wallet keeps working if its usual node or site is gone. They cannot touch your coins — every transfer is
// signed here — but a dishonest one could show wrong figures: the status bar always names the node that answered.
const allNodes = () => [...new Set([...cfg.nodes, ...(cfg.spare ?? [])])];
let chain = new XChain({ nodes: allNodes(), timeoutMs: 15_000 });
let acct = null; // the open Account
const trust = makeTrust({ nodes: () => allNodes(), cfg: () => cfg, saveCfg: (c) => { cfg = c; saveCfg(c); }, home: HOME, isDefault: () => cfg.nodes.every((n) => DEFAULT_NODES.includes(n)) });
// Light client: validator signatures checked on this computer (app/cc-light.mjs).
const certCache = new Map(); // /cert/h answers never change
async function lightGet(path) {
  if (certCache.has(path)) return certCache.get(path);
  let last;
  for (const n of trust.usable()) {
    try {
      let r;
      // a node limits requests per second: wait and try again (Retry-After, else a growing pause)
      for (let k = 0; ; k++) {
        r = await fetch(n + path, { signal: AbortSignal.timeout(20_000) });
        if (r.status !== 429 || k >= 6) break;
        await new Promise((ok) => setTimeout(ok, (Number(r.headers.get('retry-after')) || 0) * 1000 || 300 * 2 ** k));
      }
      if (r.status === 404) return { __status: 404 };
      if (r.ok && path.startsWith('/cert/')) { const j = await r.json(); if (certCache.size > 500) certCache.clear(); certCache.set(path, j); return j; }
      if (r.ok) return await r.json();
      last = new Error(`HTTP ${r.status}`);
    } catch (e) { last = e; }
  }
  throw new Error(`no node answered (${last?.message ?? 'no nodes'})`);
}
const light = makeLight({ home: HOME, net: () => trust.expected() ?? '', get: lightGet });
const certLine = (r) => r.old ? K.soft(r.note) : `seal #${r.h.toLocaleString('en-US')} signed by ${r.signers}/${r.of} validators · ${r.pct}% of stake · signatures checked here`;
// "is it really final": the certificate of the seal that holds the action, checked on this PC
async function lightCheck(id, { quiet = false } = {}) {
  try {
    const r = await light.action(id);
    if (!r.final) { if (!quiet) out(`  ${K.soft('·')} not sealed yet (${r.state})`); return null; }
    out(`  ${r.old ? K.soft('·') : K.green('✓')} ${certLine(r)}`);
    return r;
  } catch (e) { out(`  ${K.red('✗')} certificate: ${e.message}`); return false; }
}
// After a survey: talk only to nodes of the pinned network.
function useGoodNodes() { const u = trust.usable(); if (u.length && u.length !== chain.nodes.length) chain = new XChain({ nodes: u, timeoutMs: 15_000 }); }
const setNodes = (nodes) => { cfg.nodes = nodes; saveCfg(cfg); chain = new XChain({ nodes: trust.usable(), timeoutMs: 15_000 }); };
let learned = false;
async function learnNodes(from) {
  if (learned) return;
  learned = true;
  try {
    const r = await fetch(from + '/nodes', { signal: AbortSignal.timeout(6000) });
    if (!r.ok) return;
    const { nodes } = await r.json();
    const ok = (Array.isArray(nodes) ? nodes : []).filter((u) => typeof u === 'string' && /^https:\/\/[a-z0-9.-]{3,100}(:\d{1,5})?$/i.test(u) && !cfg.nodes.includes(u));
    if (!ok.length) return;
    cfg.spare = [...new Set([...ok, ...(cfg.spare ?? [])])].slice(0, 16);
    saveCfg(cfg);
    chain = new XChain({ nodes: trust.usable(), timeoutMs: 15_000 });
  } catch { /* the next run tries again */ }
}

// ───────────── chain helpers ─────────────
const sum = (list) => list.reduce((n, [a, b]) => n + b - a + 1, 0);
async function snapshot() {
  const a = acct.address;
  const [acc, stats, hist] = await Promise.all([chain.account(a).catch(() => null), getJson('/stats').catch(() => null), chain.history(a, { limit: 6 }).catch(() => null)]);
  const un = acc?.raw?.unspent ?? [];
  const free = un.filter((u) => u.final && !u.lock && !u.maturing).reduce((n, u) => n + sum(u.ranges), 0);
  const staked = un.filter((u) => u.lock).reduce((n, u) => n + sum(u.ranges), 0);
  const pending = un.filter((u) => !u.final).reduce((n, u) => n + sum(u.ranges), 0);
  return { acc, nick: acc?.nick ?? null, free, staked, pending, total: free + staked + pending, stats, hist: Array.isArray(hist) ? hist : hist?.items ?? [] };
}
async function getJson(path) {
  for (const n of trust.usable()) { try { const r = await fetch(n + path, { signal: AbortSignal.timeout(10_000) }); if (r.ok) { learnNodes(n); return { ...(await r.json()), __node: n }; } } catch { /* next */ } }
  throw new Error('no node answered');
}
async function work(label, fn) {
  const t0 = Date.now();
  const spin = '⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏';
  let k = 0, tries = 0;
  const live = (s) => (sink ? sink.spin(s) : process.stdout.write(`\r\x1b[2K${s}`));
  const done = (s) => { if (sink) { sink.spin(''); sink.line(s); } else process.stdout.write(`\r\x1b[2K${s}\n`); };
  const iv = setInterval(() => live(`  ${K.acc(spin[k++ % spin.length])} ${label}${tries ? K.soft(` · proof of work ${tries.toLocaleString('en-US')}`) : ''}`), 90);
  try { const r = await fn((t) => { tries = t; }); clearInterval(iv); done(`  ${K.green('✓')} ${label} ${K.soft(`${((Date.now() - t0) / 1000).toFixed(1)} s`)}`); return r; }
  catch (e) { clearInterval(iv); done(`  ${K.red('✗')} ${label}: ${e.message}${e.detail && e.detail !== e.message ? K.soft(` (${e.detail})`) : ''}`); throw e; }
}
const sealed = (id) => work('waiting for a seal', () => chain.waitFinal(id, { timeoutMs: 120_000 }));
// After a seal: ask every node of the network whether it is final there too.
async function crossFinal(id) {
  const f = await trust.final(id).catch(() => null);
  if (!f) return;
  const h = f.groups.find((g) => g.value.state === 'final')?.value.h;
  out(`  ${f.fin === f.asked ? K.green('✓') : K.red('✗')} ${f.note}${h ? K.soft(` · seal #${h.toLocaleString('en-US')}`) : ''}`);
  if (f.fin !== f.asked) out(`  ${K.red('!')} not every node has it final yet: run ${K.b(`check ${id.slice(0, 16)}`)} in a minute`);
  await lightCheck(id, { quiet: true });
}
// Pay: the recipient is resolved on every node (they must agree), the wallet writes a receipt, then waits for the seal
// and checks it on every node. confirm(): a last look before signing (null = no question).
async function pay({ to, units, hold = 0, pick = null, memo = null, confirm = null }) {
  const r0 = await work(`checking ${to}`, () => trust.resolve(to));
  out(`  ${K.soft('to')} ${isAddress(to) ? '' : to + ' → '}${r0.address} ${K.soft(`(${r0.note})`)}`);
  if (r0.address === acct.address) throw new Error('this is your own address');
  if (confirm && !(await confirm(r0.address))) { out(K.soft('  cancelled, nothing was signed')); return null; }
  const r = await work(`send ${xpc(units)} XPC`, (p) => chain.send(acct, r0.address, { units }, { hold, pick, memo, onProgress: p }));
  trust.receipt({ id: r.id, from: acct.address, to: r0.address, label: to, units, memo, hold });
  out(`  id ${r.id}`);
  if (hold) { out(K.soft(`  undo window ${fmtDur(hold)}: undo ${r.id.slice(0, 16)}…`)); return r; }
  await sealed(r.id);
  await crossFinal(r.id);
  return r;
}
const toUnits = (s) => { try { return parseXPC(String(s).replace(/xpc$/i, '').trim()); } catch { return null; } };
// "1-500, 900, 1200-1300" → [[1,500],[900,900],[1200,1300]]
function parseRanges(s) {
  const out2 = [];
  for (const part of String(s).split(/[\s,]+/).filter(Boolean)) {
    const m = part.replace(/^#/, '').match(/^(\d+)(?:-(\d+))?$/);
    if (!m) return null;
    const a = Number(m[1]), b = Number(m[2] ?? m[1]);
    if (!Number.isSafeInteger(a) || !Number.isSafeInteger(b) || b < a) return null;
    out2.push([a, b]);
  }
  return out2.length ? out2 : null;
}
const fmtRanges = (rs) => rs.map(([a, b]) => (a === b ? `#${a}` : `#${a}–${b}`)).join(', ');
// "30s" "5m" "2h" "1d" → ms
function parseDur(s) { const m = String(s).trim().match(/^(\d+(?:\.\d+)?)\s*(s|m|h|d)?$/i); if (!m) return null; const k = { s: 1e3, m: 6e4, h: 36e5, d: 864e5 }[(m[2] || 's').toLowerCase()]; return Math.round(Number(m[1]) * k); }
const fmtDur = (ms) => (ms >= 864e5 ? `${+(ms / 864e5).toFixed(1)} d` : ms >= 36e5 ? `${+(ms / 36e5).toFixed(1)} h` : ms >= 6e4 ? `${+(ms / 6e4).toFixed(1)} min` : `${Math.round(ms / 1e3)} s`);

// ───────────── opening a wallet ─────────────
async function openWallet() {
  for (;;) {
    const ws = cfg.wallets;
    const items = [...ws.map((w) => ({ icon: '◉', label: w.name, note: shortA(w.address), desc: `unlock with your password · ${shortA(w.address)}`, value: { open: w } })),
      { icon: '+', label: 'Create a new wallet', desc: '24 recovery words, then a password', value: 'new' }, { icon: '↺', label: 'Restore from 24 words', desc: 'type your recovery words', value: 'words' },
      { icon: '▣', label: 'Import a key file (.xkey)', desc: 'a key file saved from the site or another app', value: 'file' }, { icon: '×', label: 'Quit', desc: 'leave the app', value: 'quit' }];
    setRaw(false);
    let st = null; const look = async () => { st = await getJson('/stats').catch(() => null); };
    await look();
    const v = await menuScreen({
      title: 'WALLETS', version: VERSION, menuTitle: 'START', items, every: 15_000, tick: look,
      keys: [['↑↓', 'MOVE'], ['1-9', 'JUMP'], ['⏎', 'CHOOSE'], ['Q', 'QUIT']],
      side: () => [[[`wallet · v${VERSION}`, 't3']], [], [['signatures', 't3']], [['ML-DSA-87 + Ed25519', 't3']]],
      left: () => [
        { title: 'THIS COMPUTER', lines: [[['keys     ', 't3'], [HOME.replace(homedir(), '~').replace(/\\/g, '/'), 't1']], [['wallets  ', 't3'], [String(ws.length), 't1']],
          [['locked   ', 't3'], ['with your password', 't2']]] },
      ],
      right: () => [
        { title: 'NETWORK', tag: st ? '● LIVE' : '○ OFFLINE', tagSt: st ? 'ok' : 'bad', lines: st ? [
          [['seal     ', 't3'], ['#' + st.height.toLocaleString('en-US'), 't1b'], [`  ${ago(st.lastSeal.time)} ago`, 't2']], [['chain    ', 't3'], [st.main ? 'mainnet' : 'testnet', 't1']],
          [['nodes    ', 't3'], [`${st.validators} validators`, 't2']], [['node     ', 't3'], [String(st.__node).replace(/^https?:\/\//, ''), 't2']]] : [[['no node answered yet', 't3']], [['you can still open a wallet', 't3']]] },
      ],
    });
    if (v === null || v === 'quit') process.exit(0);
    try {
      if (v.open) {
        const pw = await ask(`password for ${v.open.name}:`, { hidden: true });
        if (pw === null) continue;
        acct = await Account.unlock(JSON.parse(readFileSync(walletFile(v.open.name), 'utf8')), pw);
        cfg.current = v.open.name; saveCfg(cfg); return;
      }
      if (v === 'new') { await newWallet(); if (acct) return; }
      if (v === 'words') {
        const w = await ask('24 words:', { words: 24 }); if (!w) continue;
        const tk = String(w).toLowerCase().split(/[^a-z]+/).filter(Boolean); WORDSET ??= new Set(wordlist());
        const off = tk.map((x, i) => (WORDSET.has(x) ? 0 : i + 1)).filter(Boolean);
        if (tk.length !== 24 || off.length > 1) { out(`  ${K.red('✗')} read ${tk.length} words, ${tk.length - off.length} of them from the xchain list${off.length ? `; not in the list: word ${off.slice(0, 12).join(', ')}${off.length > 12 ? ' …' : ''}` : ''}`); out(K.soft('    xchain words are 5 letters (like bomit, sepoz). Other words — BIP-39 from another wallet, a heading — are not xchain words.')); await pause(); continue; }
        const r = await Account.fromWords(w);
        if (r.fixed?.length) out(`  ${K.yellow('!')} fixed a typo: ${r.fixed.map((f) => `${f.was} → ${f.now}`).join(', ')}`);
        await keep(r.account); return;
      }
      if (v === 'file') {
        const p = await ask('path to the .xkey file:'); if (!p) continue;
        const pw = await ask('key file password:', { hidden: true });
        await keep(await Account.fromKeyFile(readFileSync(p.replace(/^"|"$/g, ''), 'utf8'), pw)); return;
      }
    } catch (e) { out(`  ${K.red('✗')} ${e.message}`); await pause(); }
  }
}
async function newWallet() {
  const a = await Account.create();
  clear();
  const words = a.words();
  const rows = [];
  for (let i = 0; i < 24; i += 4) rows.push(words.slice(i, i + 4).map((w, j) => `${K.soft(padL(String(i + j + 1), 2))} ${pad(K.b(w), 12)}`).join('  '));
  out(box([K.yellow('Write these 24 words on paper. They are the ONLY way back into the wallet.'), K.yellow('If you lose them, the wallet and its XPC are lost. Nobody can get them back for you.'), '', ...rows, '', `address  ${a.address}`],
    { title: 'new wallet · recovery words', hint: 'write them down, then press any key' }));
  await key();
  const n = Math.floor(Math.random() * 24);
  const chk = await ask(`check: word number ${n + 1}?`);
  if (String(chk).trim().toLowerCase() !== words[n]) { out(`  ${K.red('✗')} that is not word ${n + 1}. Start again and write them down carefully.`); await pause(); return; }
  await keep(a);
}
async function keep(a) {
  const name = (await ask('a name for this wallet:', { def: `wallet${cfg.wallets.length + 1}` }))?.trim().replace(/[^\w-]/g, '') || `wallet${cfg.wallets.length + 1}`;
  let pw;
  for (;;) {
    pw = await ask('a password (8+ characters):', { hidden: true });
    if (pw === null) return;
    if (pw.length < 8) { out(`  ${K.red('✗')} at least 8 characters`); continue; }
    if ((await ask('the same password again:', { hidden: true })) === pw) break;
    out(`  ${K.red('✗')} the two do not match`);
  }
  saveWallet(name, await a.lock(pw));
  cfg.wallets = [...cfg.wallets.filter((w) => w.name !== name), { name, address: a.address }];
  cfg.current = name; saveCfg(cfg);
  acct = a;
}

// the lines right of the logo on the home screen
const homeSide = (s, err) => [[[`wallet · v${VERSION}`, 't3']], [], s?.stats ? [['● ', 'ok'], ['LIVE ', 't1b'], [s.stats.main ? 'mainnet' : 'testnet', 't2']] : [['○ ', 'bad'], ['OFFLINE', 't1b']],
  [[s?.stats ? `seal #${s.stats.height.toLocaleString('en-US')} · ${ago(s.stats.lastSeal.time)} ago` : cut(err || 'no node answered', 34), 't3']], [[chain.nodes[0].replace(/^https?:\/\//, ''), 't3']]];

// ───────────── screens (simple mode) ─────────────
async function home({ back = false } = {}) {
  let snap = null, err = '';
  const refresh = async () => { try { snap = await snapshot(); err = ''; } catch (e) { err = e.message; } };
  await refresh();
  const items = [
    { icon: '↗', label: 'Send XPC', desc: 'pay an @nick or an x… address · timer · exact unit numbers', value: send },
    { icon: '↙', label: 'Receive', desc: 'your address and nick to share', value: receive },
    { icon: '⇄', label: 'Shared payments', desc: 'collect together · refund to all if time runs out', value: splitsScreen },
    { icon: '▤', label: 'Messages', desc: 'end-to-end encrypted, post-quantum', value: messages },
    { icon: '◆', label: 'Tokens', desc: 'tokens you hold, send or retire them', value: tokens },
    { icon: '≡', label: 'History', desc: 'everything in and out, sealed or waiting', value: history },
    { icon: '↶', label: 'Undo a transfer', desc: 'take back a payment sent with a timer', value: undoScreen },
    { icon: '◎', label: 'Settings', desc: 'nodes, wallets, recovery words', value: settings },
    { icon: '›', label: 'Expert mode', desc: 'type commands, Tab completes', value: 'expert' },
    { icon: '×', label: 'Lock & quit', desc: 'forget the key in memory and leave', value: 'quit' },
  ];
  let at = 0;
  for (;;) {
    setRaw(false);
    const v = await menuScreen({
      title: 'WALLET', version: VERSION, items, start: at, hotkeys: { r: 'refresh', e: 'expert' }, every: 15_000, tick: refresh,
      keys: [['↑↓', 'MOVE'], ['1-9', 'JUMP'], ['⏎', 'OPEN'], ['E', 'EXPERT'], ['R', 'REFRESH'], ['Q', back ? 'BACK' : 'LOCK']],
      side: () => homeSide(snap, err),
      left: () => {
        const s = snap, name = s?.nick ? '@' + s.nick : 'no nick yet', half = Math.ceil(acct.address.length / 2);
        const k = s && s.total ? Math.round((s.free / s.total) * 26) : 0;
        return [
          { title: 'BALANCE', tag: 'XPC', lines: [[[`${s ? xpc(s.total) : '…'} XPC`, 't1b']], [['━'.repeat(k), 't1'], ['─'.repeat(26 - k), 't3']],
            [['free    ', 't3'], [s ? xpc(s.free) : '—', 't1']], [['staked  ', 't3'], [s ? xpc(s.staked) : '—', 't2']], ...(s?.pending ? [[['incoming ', 't3'], [xpc(s.pending), 't2']]] : [])] },
          { title: 'YOU', tag: 'keys: this computer', lines: [[[name, 't1b']], [[acct.address.slice(0, half), 't3']], [[acct.address.slice(half), 't3']]] },
        ];
      },
      right: () => {
        const s = snap, st = s?.stats;
        const rec = (s?.hist ?? []).slice(0, 8).map((x) => {
          const inn = x.dir === 'in';
          const who = inn ? (x.fromNick ? '@' + x.fromNick : x.kind === 'reward' ? 'reward' : shortA(x.from)) : (x.toNick ? '@' + x.toNick : shortA(x.to));
          return [[inn ? '↓ ' : '↑ ', inn ? 't1b' : 't3'], [padL((inn ? '+' : '−') + xpc(x.amount), 13), inn ? 't1b' : 't1'], ['  ' + pad(cut(who, 16), 16), 't2'], [padL(ago(x.time), 5), 't3']];
        });
        return [
          { title: 'NETWORK', tag: st ? '● LIVE' : '○ OFFLINE', tagSt: st ? 'ok' : 'bad', lines: st ? [
            [['seal     ', 't3'], ['#' + st.height.toLocaleString('en-US'), 't1b'], [`  ${ago(st.lastSeal.time)} ago`, 't2']],
            [['chain    ', 't3'], [st.main ? 'mainnet' : 'testnet', 't1']], [['nodes    ', 't3'], [`${st.validators ?? '—'} validators`, 't2']],
            [['holders  ', 't3'], [String(st.holders ?? '—'), 't2']], [['node     ', 't3'], [chain.nodes[0].replace(/^https?:\/\//, ''), 't2']]] : [[[err || 'no node answered', 't3']], [['settings → nodes', 't3']]] },
          { title: 'RECENT', tag: rec.length ? `${rec.length} latest` : '', lines: rec.length ? rec : [[['nothing yet', 't3']]] },
        ];
      },
    });
    if (v === null && back) return;
    if (v === null || v === 'quit') { acct = null; clear(); out(K.soft('  locked. bye.')); process.exit(0); }
    if (v === 'refresh') { await refresh(); continue; }
    if (v === 'expert') { setRaw(false); await expert(); continue; }
    at = items.findIndex((it) => it.value === v);
    clear();
    try { await v(); } catch (e) { out(`  ${K.red('✗')} ${e.message}`); await pause(); }
    await refresh();
  }
}
const screen = (title, rows, hint = 'esc back') => { clear(); out(box(rows, { title, hint })); out(); };

async function send() {
  screen('send XPC', [K.soft('To an @nick or an x… address. Every XPC unit has its own number: you can let the app pick,'), K.soft('or choose exactly which numbers to send. An undo window lets you take it back before it lands.')]);
  const to = await ask('to (@nick or x…):'); if (!to) return;
  const found = await work(`checking ${to} on every node`, () => trust.resolve(to));
  const addr = found.address;
  out(`  ${K.soft(found.note)}`);
  const amt = await ask('amount, XPC:'); if (!amt) return;
  const units = toUnits(amt); if (!units) throw new Error('amount: a number like 2.5');
  const how = await menu((rows) => { clear(); out(box([`${K.b(xpc(units))} XPC → ${to}`, '', K.soft('Which numbered units?'), ...rows], { title: 'send · units', hint: '↑↓ · enter' })); },
    [{ label: 'Let the app pick', value: 'auto', note: 'the lowest free numbers' }, { label: 'Choose the numbers', value: 'pick', note: 'e.g. 1-500, 900' }]);
  if (how === null) return;
  let pick = null;
  if (how === 'pick') {
    const free = await chain.freeUnits(acct.address);
    clear(); out(box([K.soft('Your free units (1 XPC = 1000 units):'), ...free.slice(0, 12).map((u) => `  ${fmtRanges(u.ranges)}`), free.length > 12 ? K.soft(`  … ${free.length - 12} more`) : ''], { title: 'your numbered units' }));
    const r = parseRanges(await ask(`which ${units.toLocaleString('en-US')} units (ranges):`));
    if (!r) throw new Error('ranges like 1-500, 900, 1200-1299');
    if (sum(r) !== units) throw new Error(`these are ${sum(r)} units, the amount is ${units}`);
    pick = r;
  }
  const holdV = await menu((rows) => { clear(); out(box([K.soft('Undo window: the payment waits this long, and you can take it back meanwhile.'), ...rows], { title: 'send · timer', hint: '↑↓ · enter' })); },
    [{ label: 'Instant', value: 0 }, { label: '30 seconds', value: 30e3 }, { label: '5 minutes', value: 3e5 }, { label: '1 hour', value: 36e5 }, { label: 'Custom…', value: 'custom', note: 'up to 24 h' }]);
  if (holdV === null) return;
  let hold = holdV;
  if (holdV === 'custom') { hold = parseDur(await ask('timer (30s, 10m, 2h):')); if (hold === null || hold > 864e5) throw new Error('a time up to 24 h'); }
  const memo = (await ask('note (optional, enter to skip):')) || null;
  clear();
  out(box([`${K.soft('to     ')} ${to} ${K.soft(shortA(addr))}`, `${K.soft('amount ')} ${K.b(xpc(units))} XPC`, `${K.soft('units  ')} ${pick ? fmtRanges(pick) : 'picked by the app'}`, `${K.soft('timer  ')} ${hold ? `${fmtDur(hold)} undo window` : 'instant'}`, ...(memo ? [`${K.soft('note   ')} ${memo}`] : [])], { title: 'confirm', hint: 'y send · n cancel' }));
  if (!(await yesNo('Send?'))) return;
  const r = await work('signing (Ed25519 + ML-DSA-87)', (p) => chain.send(acct, addr, { units }, { hold, memo, pick, onProgress: p }));
  trust.receipt({ id: r.id, from: acct.address, to: addr, label: to, units, memo, hold });
  if (hold) {
    out(`\n  ${K.acc('')} undo window open for ${fmtDur(hold)}. Press ${K.b('u')} to undo, any other key to leave it.`);
    const k = await key();
    if (k.name === 'u') { const u = await work('undoing', (p) => chain.undo(acct, r.id, { onProgress: p })); out(`  ${K.green('↩')} undone ${K.soft(u.id.slice(0, 12))}`); await pause(); return; }
    out(`  ${K.soft('it lands when the timer ends · id')} ${r.id.slice(0, 16)}…`); await pause(); return;
  }
  await sealed(r.id);
  await crossFinal(r.id);
  out(`  ${K.green('✓')} sent ${xpc(units)} XPC to ${to}`); await pause();
}

async function receive() {
  const s = await snapshot();
  screen('receive', [`${K.soft('nick    ')} ${s.nick ? K.b('@' + s.nick) : K.soft('none — a nick is easier to share (Settings)')}`, `${K.soft('address ')} ${K.b(acct.address)}`, '', K.soft('Anyone can pay you with either. Payment link:'), `xchain:pay?to=${acct.address}`]);
  await pause();
}

async function history() {
  const h = await chain.history(acct.address, { limit: 30 });
  const items = h.items ?? h;
  screen('history', items.length ? items.map((x) => {
    const inn = x.dir === 'in';
    const who = inn ? (x.fromNick ? '@' + x.fromNick : x.kind === 'reward' ? 'reward' : shortA(x.from)) : (x.toNick ? '@' + x.toNick : shortA(x.to));
    return `${K.soft(pad(new Date(x.time).toLocaleString('en-GB').slice(0, 17), 18))}${inn ? K.green('↓ +') : K.red('↑ −')}${pad(xpc(x.amount), 12)} ${pad(cut(who, 16), 16)} ${K.soft(x.state)}${x.memo ? K.soft(' · ' + cut(x.memo, 20)) : ''}`;
  }) : [K.soft('Nothing yet.')]);
  await pause();
}

async function undoScreen() {
  screen('undo a transfer', [K.soft('A transfer sent with a timer can be taken back until it is sealed.'), K.soft('Paste its id (shown after sending; also in History).')]);
  const id = await ask('transfer id:'); if (!id) return;
  const r = await work('undoing', (p) => chain.undo(acct, id.trim(), { onProgress: p }));
  await sealed(r.id); out(`  ${K.green('↩')} undone`); await pause();
}

// ───────────── shared payments ─────────────
const STATUS = { open: K.acc('OPEN'), done: K.green('PAID'), cancelled: K.soft('CANCELLED'), expired: K.yellow('EXPIRED · REFUNDED') };
const nm = (p) => (p?.nick ? '@' + p.nick : shortA(p?.address));
function splitRows(s) {
  const rows = [`${K.b(xpc(s.goal))} XPC → ${nm(s.to)}   ${STATUS[s.status] ?? s.status}`, `${bar(s.total, s.goal, 30)} ${xpc(s.total)} / ${xpc(s.goal)}`,
    K.soft(`${s.memo ? s.memo + ' · ' : ''}until ${new Date(s.until).toLocaleString('en-GB')} · by ${nm(s.creator)}`)];
  if (s.parts) for (const p of s.parts) rows.push(`  ${p.paid ? K.green('●') : K.soft('○')} ${pad(nm(p), 18)} ${padL(xpc(p.amount), 12)} XPC  ${p.paid ? K.green('paid') : K.soft('not yet')}`);
  else for (const p of s.paid) rows.push(`  ${K.green('●')} ${pad(nm(p), 18)} ${padL(xpc(p.amount), 12)} XPC`);
  rows.push(K.soft(`id ${s.id}`));
  return rows;
}
async function splitsScreen() {
  for (;;) {
    const list = await chain.splits({ who: acct.address, limit: 30 });
    const items = [{ label: 'New shared payment', value: 'new' }, { label: 'Open one by id', value: 'id' },
      ...list.map((s) => ({ label: `${xpc(s.goal)} → ${cut(nm(s.to), 12)}`, note: `${strip(STATUS[s.status] ?? s.status)} · ${xpc(s.total)}/${xpc(s.goal)}`, value: s }))];
    const v = await menu((rows) => out(box([K.soft('Collect XPC together. The chain holds what is paid; at the goal it goes to the recipient at once.'), K.soft('If time runs out first, everyone is refunded automatically.'), '---', ...rows], { title: 'shared payments', hint: '↑↓ · enter · esc back' })), items);
    if (v === null) return;
    try {
      if (v === 'new') await newSplit();
      else if (v === 'id') { const id = await ask('payment id:'); if (id) await splitDetail(await chain.split(id.trim())); }
      else await splitDetail(v);
    } catch (e) { out(`  ${K.red('✗')} ${e.message}`); await pause(); }
  }
}
async function splitDetail(s) {
  const me = acct.address;
  const mine = s.parts?.find((p) => p.address === me);
  const open = s.status === 'open' && s.until > Date.now();
  const acts = [];
  if (open && mine && !mine.paid) acts.push({ label: `Pay my part · ${xpc(mine.amount)} XPC`, value: 'pay' });
  if (open && !s.parts) acts.push({ label: 'Chip in', value: 'chip', note: `up to ${xpc(s.goal - s.total)}` });
  if (open && s.creator.address === me) acts.push({ label: 'Cancel · refund everyone', value: 'cancel' });
  acts.push({ label: 'Back', value: null });
  const v = await menu((rows) => out(box([...splitRows(s), '---', ...rows], { title: 'shared payment', hint: '↑↓ · enter' })), acts);
  if (!v) return;
  if (v === 'pay' || v === 'chip') {
    const n = v === 'pay' ? mine.amount : toUnits(await ask('how much, XPC:'));
    if (!n) return;
    if (!(await yesNo(`Pay ${xpc(n)} XPC into this payment?`))) return;
    const r = await work('signing', (p) => chain.chipIn(acct, s.id, n, { onProgress: p })); await sealed(r.id);
  } else if (v === 'cancel') {
    if (!(await yesNo('Cancel and refund everyone who paid?'))) return;
    const r = await work('signing', (p) => chain.cancelSplit(acct, s.id, { onProgress: p })); await sealed(r.id);
  }
  out(`  ${K.green('✓')} done`); await pause();
}
async function newSplit() {
  const mode = await menu((rows) => { clear(); out(box([K.soft('Who pays?'), ...rows], { title: 'new shared payment' })); },
    [{ label: 'A list of payers', value: 'list', note: 'each pays an exact part' }, { label: 'Anyone can chip in', value: 'open', note: 'until the goal' }]);
  if (!mode) return;
  clear();
  const to = await ask('recipient (@nick or x…):'); if (!to) return;
  const dest = await chain.resolve(to);
  let parts = null, goal;
  if (mode === 'list') {
    parts = [];
    out(K.soft('  payers one by one; empty line to finish'));
    for (;;) {
      const who = await ask(`payer ${parts.length + 1} (@nick or x…):`); if (!who) break;
      const a = toUnits(await ask(`  ${who} pays, XPC:`)); if (!a) { out(`  ${K.red('✗')} a number`); continue; }
      parts.push({ who: await chain.resolve(who), label: who, amount: a });
    }
    if (!parts.length) return;
    goal = parts.reduce((n, p) => n + p.amount, 0);
  } else { goal = toUnits(await ask('goal, XPC:')); if (!goal) return; }
  const t = parseDur(await ask('time to collect (e.g. 30m, 24h, 7d):', { def: '24h' }));
  if (!t || t < 61e3 || t > 90 * 864e5) throw new Error('from a minute to 90 days');
  const memo = (await ask('note (optional):')) || null;
  clear();
  out(box([`${K.soft('to    ')} ${to}`, `${K.soft('total ')} ${K.b(xpc(goal))} XPC`, ...(parts ? parts.map((p) => `${K.soft('      ')} ${pad(p.label, 18)} ${xpc(p.amount)} XPC`) : [`${K.soft('who   ')} anyone`]), `${K.soft('time  ')} ${fmtDur(t)}, then refunds if not complete`, ...(memo ? [`${K.soft('note  ')} ${memo}`] : [])], { title: 'confirm' }));
  if (!(await yesNo('Open it?'))) return;
  const r = await work('signing', (p) => chain.openSplit(acct, { to: dest, goal, parts: parts && parts.map(({ who, amount }) => ({ who, amount })), until: Date.now() + t, memo }, { onProgress: p }));
  await sealed(r.id);
  out(`  ${K.green('✓')} opened. Share this id with the payers:\n  ${K.b(r.id)}`); await pause();
}

// ───────────── messages ─────────────
async function messages() {
  const s = await snapshot();
  if (!s.nick) { screen('messages', [K.soft('The messenger is for accounts with a nick. Take one in Settings → Nick.')]); return pause(); }
  const me = await chain.msgKeys(acct.address).catch(() => null);
  if (!me) {
    const relays = await chain.relays();
    if (!relays.length) { screen('messages', [K.soft('No relay is open on the chain yet.')]); return pause(); }
    const rel = await menu((rows) => out(box([K.soft('Turn the messenger on: your public keys go into your profile; secret keys come from your words.'), K.soft('Pick a relay — it keeps sealed boxes and never sees who writes or what.'), '---', ...rows], { title: 'messages · turn on' })),
      relays.map((r) => ({ label: r.name, note: r.url, value: r.service })));
    if (!rel) return;
    const r = await work('publishing keys (X25519 + ML-KEM-1024)', (p) => chain.publishMsgKeys(acct, rel, { onProgress: p }));
    await sealed(r.id);
  }
  for (;;) {
    const inbox = await work('opening the mailbox', () => chain.inbox(acct)).catch(() => []);
    const v = await menu((rows) => out(box([...inbox.slice(-8).map((m) => `${K.acc(pad(m.nick ? '@' + m.nick : shortA(m.from), 14))} ${cut(m.text, W() - 24)}`), ...(inbox.length ? [] : [K.soft('No new messages.')]), '---', ...rows], { title: 'messages', tag: K.soft('end-to-end · post-quantum'), hint: '↑↓ · enter · esc back' })),
      [{ label: 'Write', value: 'write' }, { label: 'Refresh', value: 'refresh' }, ...(inbox.length ? [{ label: 'Delete read from relay', value: 'ack' }] : [])]);
    if (!v) return;
    try {
      if (v === 'write') { const to = await ask('to @nick:'); if (!to) continue; const text = await ask('message:'); if (!text) continue; await work('sealing and sending', () => chain.sendMessage(acct, to, text)); }
      if (v === 'ack') await chain.ackMessages(acct, inbox.map((m) => m.box));
    } catch (e) { out(`  ${K.red('✗')} ${e.message}`); await pause(); }
  }
}

// ───────────── tokens ─────────────
async function tokens() {
  const mine = await chain.tokensOf(acct.address).catch(() => []);
  const v = await menu((rows) => out(box([...(mine.length ? mine.map((t) => `${K.b(pad(t.label ?? t.symbol, 12))} ${padL(String((t.amount ?? t.balance) / 10 ** (t.decimals ?? 0)), 16)}  ${K.soft(t.name ?? '')}`) : [K.soft('No tokens.')]), '---', ...rows], { title: 'tokens' })),
    [{ label: 'Send a token', value: 'send' }, { label: 'Issue a token', value: 'create', note: 'deposit, refundable' }, { label: 'Back', value: null }]);
  if (v === 'send') {
    const sym = (await ask('symbol:'))?.toUpperCase(); const t = mine.find((x) => (x.label ?? x.symbol) === sym || x.symbol === sym); if (!t) throw new Error('you have no such token');
    const to = await chain.resolve(await ask('to:')); const n = Math.round(Number(await ask('amount:')) * 10 ** (t.decimals ?? 0));
    const r = await work('signing', (p) => chain.token(acct, 'send', { id: t.id, to, amount: n, memo: null }, { onProgress: p })); await sealed(r.id);
  } else if (v === 'create') {
    const symbol = (await ask('symbol (2–10 capitals):'))?.toUpperCase(); if (!symbol) return;
    const name = await ask('name:'); const decimals = Number(await ask('decimals 0–8:', { def: '0' })); const supply = Math.round(Number(await ask('initial supply:')) * 10 ** decimals);
    const pad0 = await chain.padInfo(acct.address);
    if (!(await yesNo(`Issue ${symbol}? Locks ${xpc(pad0.deposits.token)} XPC (refundable) + 10 XPC fee`))) return;
    const r = await work('signing', (p) => chain.token(acct, 'create', { symbol, name, decimals, supply, max: null, mintable: true }, { onProgress: p })); await sealed(r.id);
  } else return;
  out(`  ${K.green('✓')} done`); await pause();
}

// ───────────── settings ─────────────
async function settings() {
  for (;;) {
    const v = await menu((rows) => out(box([`${K.soft('nodes  ')} ${cfg.nodes.join(', ')}`, `${K.soft('home   ')} ${HOME}`, '---', ...rows], { title: 'settings' })),
      [{ label: 'Take a nick', value: 'nick' }, { label: 'Nodes', value: 'nodes', note: 'which nodes to use' }, { label: 'Show my 24 words', value: 'words' }, { label: 'Back', value: null }]);
    if (!v) return;
    try {
      if (v === 'nick') {
        const n = (await ask('nick (a-z, 0-9, _):'))?.replace(/^@/, '').toLowerCase(); if (!n) continue;
        const st = await chain.nickStatus(n); if (st.status !== 'free') throw new Error(`@${n} is ${st.status}`);
        if (!(await yesNo(`Take @${n} for ${xpc(st.price)} XPC?`))) continue;
        const r = await work('signing', (p) => chain.claimNick(acct, n, { onProgress: p })); await sealed(r.id); out(`  ${K.green('✓')} you are @${n}`); await pause();
      }
      if (v === 'nodes') {
        const u = await ask('nodes, comma separated (https://…):', { def: cfg.nodes.join(',') });
        const list = u.split(',').map((x) => x.trim().replace(/\/+$/, '')).filter((x) => /^https?:\/\//.test(x));
        if (list.length) setNodes(list);
      }
      if (v === 'words') {
        if (!(await yesNo('Show the words on screen? Make sure nobody is looking.'))) continue;
        const w = acct.words(); clear(); out(box([...Array.from({ length: 6 }, (_, i) => w.slice(i * 4, i * 4 + 4).map((x, j) => `${K.soft(padL(String(i * 4 + j + 1), 2))} ${pad(x, 12)}`).join('  '))], { title: '24 words' })); await pause();
      }
    } catch (e) { out(`  ${K.red('✗')} ${e.message}`); await pause(); }
  }
}

// ───────────── expert mode: commands ─────────────
const HELP = [
  ['balance', 'free / staked / incoming XPC'], ['send <to> <xpc> [--hold 30s] [--units 1-500,900] [--memo "…"]', 'pay; --units picks the exact numbers'],
  ['undo <id>', 'take back a transfer sent with --hold'], ['units', 'your free numbered units'], ['history [n]', 'last n transfers'],
  ['split new <to> --parts @a:100,@b:100 | --goal 300 [--time 24h] [--memo "…"]', 'open a shared payment'], ['split pay <id> [xpc]', 'pay your part / chip in'],
  ['split cancel <id>', 'cancel, refund everyone'], ['split list | split show <id>', 'your shared payments'],
  ['msg inbox | msg send <@nick> <text>', 'end-to-end messages'],
  ['nick <name>', 'take a nick'], ['info', 'network facts'], ['node list | node add <url> | node rm <url> | node forget', 'nodes this app uses (+ spares learned from the network)'],
  ['address', 'your address'],
  ['', 'TRUST'], ['doctor', 'check this copy, crypto, wallet files, every node, the clock'], ['receipts [n]', 'payments sent from this wallet (kept on this PC)'],
  ['check <id>', 'is it final — every node, and the validator signatures checked here'], ['audit [who]', 'is every source of the balance in a certified seal (checked here)'], ['send … --yes', 'skip the last look before signing (one-shot mode)'],
  ['', 'APP'], ['verify <file> <manifest>', 'is a copy of this app genuine? (no wallet needed)'], ['help', 'this list'], ['clear', 'clear the terminal (command center)'], ['menu', 'the classic arrow-key screens'], ['exit', 'leave expert mode / lock and quit'],
];
HELP.splice(0, 0, ['', 'WALLET']); HELP.push(...HELP2);
const CMDS = ['balance', 'send', 'undo', 'units', 'history', 'split', 'msg', 'token', 'nick', 'info', 'node', 'address', 'doctor', 'receipts', 'check', 'audit', ...CMDS2, 'help', 'exit'];
const SUB = { split: ['new', 'pay', 'cancel', 'list', 'show'], msg: ['inbox', 'send'], node: ['list', 'add', 'rm', 'forget'], ...SUB2 };
let jsonOut = false;
let oneShot = false; // xchain <command> … (not the command center or expert mode)
const extra = extraCommands({ chain: () => chain, acct: () => acct, out, K, work: (l, f) => (jsonOut ? f(() => {}) : work(l, f)), sealed: (id) => sealed(id), yesNo: (q) => (process.stdin.isTTY ? yesNo(q) : false), pad, padL, parseDur, fmtDur, shortA, json: () => jsonOut });
function words(line) { const r = []; let m; const re = /"([^"]*)"|'([^']*)'|(\S+)/g; while ((m = re.exec(line))) r.push(m[1] ?? m[2] ?? m[3]); return r; }
function opts(args) { const o = {}, rest = []; for (let i = 0; i < args.length; i++) { if (args[i].startsWith('--')) { o[args[i].slice(2)] = args[i + 1] && !args[i + 1].startsWith('--') ? args[++i] : true; } else rest.push(args[i]); } return { o, rest }; }

async function run(line) {
  const [cmd, ...args] = words(line);
  const { o, rest } = opts(args);
  jsonOut = Boolean(o.json);
  const need = (v, what) => { if (v === undefined || v === null || v === '') throw new Error(`missing ${what} — see help`); return v; };
  switch (cmd) {
    case undefined: return;
    case 'help': {
      const w = sink?.width?.() ?? 120, cw = Math.min(64, Math.max(...HELP.map(([c]) => c.length)));
      const only = rest[0]?.toLowerCase();
      for (const [c, d] of HELP) { if (only && !(c.startsWith(only) || (!c && d.toLowerCase().includes(only)))) continue; if (!c) { out(''); out(`  ${K.b(d)}`); continue; } if (cw + d.length + 5 <= w && c.length <= cw) out(`  ${K.acc(pad(c, cw))}  ${K.soft(d)}`); else { out(`  ${K.acc(c)}`); out(`      ${K.soft(d)}`); } }
      return;
    }
    case 'address': out(acct.address); return;
    case 'balance': {
      const [s, c] = await Promise.all([snapshot(), trust.account(acct.address).catch((e) => ({ note: e.message, split: false, asked: 0 }))]);
      out(`${K.b(xpc(s.total))} XPC  ${K.soft(`free ${xpc(s.free)} · staked ${xpc(s.staked)} · incoming ${xpc(s.pending)}`)}${s.nick ? K.soft(`  @${s.nick}`) : ''}`);
      out(`  ${c.split ? K.red('✗') : c.asked > 1 ? K.green('✓') : K.soft('·')} ${c.split ? K.red(c.note) : K.soft(c.note)}`);
      return;
    }
    case 'doctor': { const n = await doctor({ chainLine: async () => chainLine(await trust.survey()), trust, out, K, pad, version: VERSION, releasePub: RELEASE_PUB, home: HOME.replace(homedir(), '~').replace(/\\/g, '/'), cfg: () => cfg, selfTest }); if (n) process.exitCode = 1; return; }
    case 'receipts': {
      const list = trust.receipts(acct?.address ?? null).slice(-(Number(rest[0]) || 20));
      if (!list.length) { out(K.soft('  no receipts yet: every payment sent from this wallet is written to ~/.xchain/receipts.jsonl')); return; }
      for (const r of list) out(`  ${new Date(r.time).toISOString().slice(0, 16).replace('T', ' ')}  -${pad(xpc(r.units), 12)} ${pad(r.label && r.label !== r.to ? r.label : shortA(r.to), 20)} ${r.id.slice(0, 16)}…${r.memo ? K.soft(`  ${r.memo}`) : ''}`);
      out(K.soft('  check one on every node: check <id>'));
      return;
    }
    case 'check': {
      let id = need(rest[0], '<id>');
      if (!/^[0-9a-f]{96}$/.test(id)) { const hit = trust.receipts().filter((r) => r.id.startsWith(id)); if (hit.length !== 1) throw new Error(hit.length ? 'more than one receipt starts like that — give more characters' : 'give the full id (or the start of one of your receipts)'); id = hit[0].id; }
      const f = await trust.final(id);
      if (jsonOut) { out(JSON.stringify(f)); return; }
      for (const g of f.groups) out(`  ${g.value.state === 'final' ? K.green('✓') : g.value.state === 'unknown' ? K.red('?') : K.soft('·')} ${pad(g.value.state, 9)}${g.value.h ? `seal #${g.value.h.toLocaleString('en-US')}  ` : ''}${K.soft(g.nodes.map(trust.host).join(', '))}`);
      for (const n of f.failed) out(`  ${K.red('✗')} ${trust.host(n)} ${K.soft('did not answer')}`);
      out(`  ${f.split ? K.red('nodes disagree') : K.soft(f.note)}`);
      await lightCheck(id);
      return;
    }
    case 'audit': {
      // every source of this account's coins: is it in a seal certified by the validators? (checked here)
      const who = rest[0] ? (await trust.resolve(rest[0])).address : need(acct?.address, 'a wallet or <who>');
      const a = await chain.account(who);
      const un = a.raw.unspent ?? [];
      let good = 0, old = 0, pend = 0, bad = 0, unk = 0, units = 0;
      const sync = await light.sync().catch((e) => e);
      if (sync instanceof Error) { out(`  ${K.red('✗')} ${sync.message}`); return; }
      for (const u of un) {
        const n = sum(u.ranges);
        if (!u.final) { pend++; continue; }
        const m = /reward for seal #(\d+)/.exec(u.from ?? '');
        try {
          const r = m ? await light.reward(u.parent, Number(m[1]), who, u.ranges) : await light.action(u.parent);
          if (r.old) old++; else if (r.final === false) { bad++; out(`  ${K.red('✗')} ${u.parent.slice(0, 16)}… the node calls it final, but no seal holds it`); } else { good++; units += n; }
        } catch (e) {
          if (e instanceof LightError) { bad++; out(`  ${K.red('✗')} ${xpc(n)} XPC from ${u.parent.slice(0, 16)}…: ${e.message}`); }
          else unk++; // the node did not answer: not a forgery, just not checked
        }
      }
      out(`  ${bad ? K.red('✗') : K.green('✓')} ${good} source${good === 1 ? '' : 's'} certified (${xpc(units)} XPC)${old ? K.soft(` · ${old} sealed before the checkpoint (cross-checked only)`) : ''}${pend ? K.soft(` · ${pend} not sealed yet`) : ''}${unk ? K.yellow(` · ${unk} not checked (node did not answer — run again)`) : ''}${bad ? K.red(` · ${bad} FAILED`) : ''}`);
      out(K.soft(`  validator sets verified from seal #${light.checkpoint()?.h.toLocaleString('en-US')} to #${light.last()?.h.toLocaleString('en-US')} · a coin spent later than a node admits is caught only by asking several nodes`));
      if (bad) process.exitCode = 1;
      return;
    }
    case 'info': { const s = await getJson('/stats'); out(`net ${s.net.slice(0, 16)}…  ${s.main ? 'main' : 'test'}  seal #${s.height}  validators ${s.validators}  holders ${s.holders}  node ${s.__node}`); return; }
    case 'units': { const f = await chain.freeUnits(acct.address); for (const u of f) out(`  ${fmtRanges(u.ranges)}  ${K.soft(`${sum(u.ranges)} units`)}`); return; }
    case 'history': { const h = await chain.history(acct.address, { limit: Number(rest[0]) || 20 }); for (const x of h.items ?? h) out(`  ${new Date(x.time).toISOString().slice(0, 19)}  ${x.dir === 'in' ? '+' : '-'}${pad(xpc(x.amount), 12)} ${pad(x.dir === 'in' ? (x.fromNick ? '@' + x.fromNick : x.from ?? x.kind) : (x.toNick ? '@' + x.toNick : x.to), 20)} ${x.state}  ${x.id.slice(0, 12)}`); return; }
    case 'send': {
      const to = need(rest[0], '<to>'); const units = toUnits(need(rest[1], '<xpc>')); if (!units) throw new Error('amount: a number');
      const hold = o.hold ? parseDur(o.hold) : 0; if (hold === null || hold > 864e5) throw new Error('--hold up to 24h (30s, 5m, 2h)');
      const pick = o.units ? parseRanges(o.units) : null; if (o.units && !pick) throw new Error('--units like 1-500,900');
      const memo = typeof o.memo === 'string' ? o.memo : null;
      // one-shot in a terminal: a last look before signing (--yes skips it; scripts without a terminal are not asked)
      const confirm = oneShot && tty && process.stdin.isTTY && !o.yes && !jsonOut
        ? async (addr) => { out(`  ${K.b(xpc(units))} XPC → ${addr}${hold ? ` · undo window ${fmtDur(hold)}` : ''}${memo ? ` · «${memo}»` : ''}`); const y = await yesNo('Sign and send?'); setRaw(false); process.stdin.pause(); return y; } : null;
      await pay({ to, units, hold, pick, memo, confirm }); return;
    }
    case 'undo': { const r = await work('undo', (p) => chain.undo(acct, need(rest[0], '<id>'), { onProgress: p })); await sealed(r.id); return; }
    case 'nick': { const n = need(rest[0], '<name>').replace(/^@/, ''); const r = await work(`claim @${n}`, (p) => chain.claimNick(acct, n, { onProgress: p })); await sealed(r.id); whoCache = n; return; }
    case 'split': {
      const sub = rest[0];
      if (sub === 'list') { for (const s of await chain.splits({ who: acct.address })) out(`  ${pad(strip(STATUS[s.status] ?? s.status), 20)} ${pad(xpc(s.total) + '/' + xpc(s.goal), 22)} → ${pad(nm(s.to), 16)} ${s.id.slice(0, 16)}…`); return; }
      if (sub === 'show') { for (const r of splitRows(await chain.split(need(rest[1], '<id>')))) out('  ' + r); return; }
      if (sub === 'pay') {
        const s = await chain.split(need(rest[1], '<id>'));
        const n = rest[2] ? toUnits(rest[2]) : s.parts?.find((p) => p.address === acct.address)?.amount;
        if (!n) throw new Error('give the amount (open payments) — or you are not on the list');
        const r = await work(`pay ${xpc(n)} XPC`, (p) => chain.chipIn(acct, s.id, n, { onProgress: p })); await sealed(r.id); return;
      }
      if (sub === 'cancel') { const r = await work('cancel', (p) => chain.cancelSplit(acct, need(rest[1], '<id>'), { onProgress: p })); await sealed(r.id); return; }
      if (sub === 'new') {
        const to = need(rest[1], '<to>');
        let parts = null, goal = null;
        if (typeof o.parts === 'string') parts = o.parts.split(',').map((x) => { const [w, a] = x.split(':'); const n = toUnits(a); if (!w || !n) throw new Error('--parts @a:100,@b:50'); return { who: w, amount: n }; });
        else goal = toUnits(need(o.goal, '--parts or --goal'));
        const t = parseDur(o.time ?? '24h'); if (!t || t < 61e3 || t > 90 * 864e5) throw new Error('--time from 1m to 90d');
        const r = await work('open shared payment', (p) => chain.openSplit(acct, { to, goal, parts, until: Date.now() + t, memo: typeof o.memo === 'string' ? o.memo : null }, { onProgress: p }));
        await sealed(r.id); out(`  id ${r.id}`); return;
      }
      throw new Error('split new | pay | cancel | list | show');
    }
    case 'msg': {
      if (rest[0] === 'inbox') { for (const m of await chain.inbox(acct)) out(`  ${K.acc(m.nick ? '@' + m.nick : shortA(m.from))}  ${m.text}`); return; }
      if (rest[0] === 'send') { await work('seal and send', () => chain.sendMessage(acct, need(rest[1], '<@nick>'), need(rest.slice(2).join(' '), '<text>'))); return; }
      throw new Error('msg inbox | msg send <@nick> <text>');
    }
    case 'node': {
      if (rest[0] === 'add') { const u = need(rest[1], '<url>').replace(/\/+$/, ''); setNodes([...new Set([...cfg.nodes, u])]); }
      else if (rest[0] === 'rm') setNodes(cfg.nodes.filter((n) => n !== rest[1]).length ? cfg.nodes.filter((n) => n !== rest[1]) : DEFAULT_NODES);
      if (rest[0] === 'forget') { cfg.spare = []; saveCfg(cfg); setNodes(cfg.nodes); }
      if (rest[0] === 'add') {
        const p = (await trust.survey({ fresh: true })).rows.find((r) => r.n === rest[1].replace(/\/+$/, ''));
        if (p && p.ok && !p.netOk) { setNodes(cfg.nodes.filter((n) => n !== p.n)); throw new Error(`${p.n} is on another network (${p.net.slice(0, 12)}…) — not added`); }
      }
      const s = await trust.survey({ fresh: true });
      for (const r of s.rows) {
        const st = !r.ok ? K.soft(`no answer (${r.err})`) : !r.netOk ? K.red('ANOTHER NETWORK — not used') : `${K.soft(`seal #${r.height.toLocaleString('en-US')} · ${r.ms} ms · code ${r.commit ?? '?'}`)}${r.behind ? K.red(` · ${r.behind} behind`) : ''}`;
        out(`  ${r.netOk ? K.green('●') : K.red('●')} ${pad(r.n, 40)} ${st}${cfg.nodes.includes(r.n) ? '' : K.soft('  · spare')}`);
      }
      out(K.soft(`  ${s.expected ? `network ${s.expected.slice(0, 16)}…${s.expected === MAINNET ? ' (mainnet)' : ''} pinned` : 'no network pinned yet'} · spares are learned from the network; node forget clears them`));
      useGoodNodes();
      return;
    }
    default: if (await extra.run(cmd, rest, o)) return; throw new Error(`unknown command «${cmd}» — type help`);
  }
}

async function expert() {
  clear();
  out(`${K.acc('xchain')} ${K.soft('expert mode · Tab completes · help lists commands · exit returns')}`);
  const completer = (line) => {
    const p = words(line); const endsSpace = /\s$/.test(line);
    if (p.length <= 1 && !endsSpace) { const hits = CMDS.filter((c) => c.startsWith(p[0] ?? '')); return [hits.length ? hits : CMDS, p[0] ?? '']; }
    if (SUB[p[0]] && (p.length === 1 || (p.length === 2 && !endsSpace))) { const cur = endsSpace ? '' : p[1] ?? ''; const hits = SUB[p[0]].filter((c) => c.startsWith(cur)); return [hits, cur]; }
    return [[], line];
  };
  const rl = createInterface({ input: process.stdin, output: process.stdout, completer, terminal: true, historySize: 200 });
  const prompt = () => rl.setPrompt(`${K.acc('xchain')}${K.soft('›')} `) || rl.prompt();
  await new Promise((done) => {
    prompt();
    rl.on('line', async (line) => {
      if (line.trim() === 'exit' || line.trim() === 'quit') { rl.close(); return; }
      rl.pause();
      try { await run(line.trim()); } catch (e) { out(`  ${K.red('✗')} ${e.message}${e.detail && e.detail !== e.message ? K.soft(` (${e.detail})`) : ''}`); }
      rl.resume(); prompt();
    });
    rl.on('close', done);
  });
}

// ───────────── the command center (the default full-screen view) ─────────────
let whoCache = null;
async function center() {
  setRaw(false);
  whoCache = (await chain.account(acct.address).catch(() => null))?.nick ?? null;
  return commandCenter({
    version: VERSION, home: HOME, histFile: join(HOME, 'history'),
    walletName: process.env.XCHAIN_WORDS ? 'from words' : cfg.current ?? '',
    who: () => (whoCache ? '@' + whoCache : shortA(acct.address)),
    nodes: () => allNodes(), commands: CMDS,
    run: (line) => run(line),
    setSink: (s) => { sink = s; },
    complete: (line) => {
      const p = words(line); const endsSpace = /\s$/.test(line);
      const all = [...CMDS, 'clear', 'menu'];
      if (p.length <= 1 && !endsSpace) return [all.filter((c) => c.startsWith(p[0] ?? '')), p[0] ?? ''];
      if (SUB[p[0]] && (p.length === 1 || (p.length === 2 && !endsSpace))) { const cur = endsSpace ? '' : p[1] ?? ''; return [SUB[p[0]].filter((c) => c.startsWith(cur)), cur]; }
      return [[], ''];
    },
    classic: () => home({ back: true }),
  });
}

// ───────────── start ─────────────
async function unlockCurrent() {
  if (process.env.XCHAIN_WORDS) { acct = (await Account.fromWords(process.env.XCHAIN_WORDS)).account; return; }
  const w = cfg.wallets.find((x) => x.name === (process.env.XCHAIN_WALLET || cfg.current)) ?? cfg.wallets[0];
  if (!w) throw new Error('no wallet yet: run `xchain` once to create or restore one');
  const pw = process.env.XCHAIN_PASSWORD ?? (await ask(`password for ${w.name}:`, { hidden: true }));
  acct = await Account.unlock(JSON.parse(readFileSync(walletFile(w.name), 'utf8')), pw);
}

const argv = process.argv.slice(2);
// `xchain … | head` closes the pipe early: stop quietly instead of crashing
process.stdout.on('error', (e) => { if (e.code === 'EPIPE') process.exit(process.exitCode ?? 0); throw e; });
try {
  if (argv[0] === '--version' || argv[0] === 'version') { out(`xchain ${VERSION}`); process.exit(0); }
  if (argv[0] === 'verify') { await verifyCopy(argv[1], argv[2]); process.exit(0); }
  if (argv[0] === '--help' || argv[0] === '-h') { for (const [c, d] of HELP) out(c ? `  ${pad(c, 64)} ${d}` : `
  ${d}`); process.exit(0); }
  if (!argv.length || argv[0] === 'menu') {
    await startUp(); if (process.env.XCHAIN_WORDS) await unlockCurrent(); else await openWallet();
    if (argv[0] === 'menu' || !tty || process.env.XCHAIN_CLASSIC || (process.stdout.columns || 80) < 72 || (process.stdout.rows || 24) < 20) await home();
    else { await center(); acct = null; out(K.soft('  locked. bye.')); process.exit(0); }
  }
  else if (argv[0] === 'expert') { await trust.survey(); useGoodNodes(); await unlockCurrent(); setRaw(false); await expert(); process.exit(0); }
  else { const { o: f, rest: r } = opts(argv.slice(1)); oneShot = true; await trust.survey(); useGoodNodes(); if (!isReadOnly(argv[0], r, f) && !['doctor', 'check', 'node', 'info', 'receipts'].includes(argv[0]) && !(argv[0] === 'audit' && r[0])) await unlockCurrent(); setRaw(false); await run(argv.map((a) => (/\s/.test(a) ? `"${a}"` : a)).join(' ')); process.exitCode = 0; }
} catch (e) { setRaw(false); out(`  ${K.red('✗')} ${e.message}${e.detail ? K.soft(` (${e.detail})`) : ''}`); process.exitCode = 1; setTimeout(() => process.exit(1), 150); } // let sockets close first (Windows)
