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
export const utf8 = (s) => enc.encode(s);
export const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
export const fromHex = (h) => Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));
export const concat = (...a) => { const out = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let o = 0; for (const x of a) { out.set(x, o); o += x.length; } return out; };
export const randomBytes = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));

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
export const sha512 = (m) => sha512core(asBytes(m), IV512, 64);
export const sha384 = (m) => sha512core(asBytes(m), IV384, 48);
export const hash = (s) => toHex(sha384(s)); // like hash() in src/crypto.mjs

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

export class Shake {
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
export const shake256 = (bytes, n) => new Shake(256).update(bytes).read(n);
export const shake128 = (bytes, n) => new Shake(128).update(bytes).read(n);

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
export function mldsaKeygen(xi) {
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
export function mldsaSkDecode(b) {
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
export function mldsaSign(sk, msg, rnd = randomBytes(32), ctx = NO_CTX) {
  return mldsaSignMu(sk, shake256(concat(sk.tr, mprime(msg, ctx)), 64), rnd);
}

// ML-Sign_internal from μ (FIPS 204, Algorithm 7). rnd = 32 zero bytes → the deterministic variant.
export function mldsaSignMu(sk, mu, rnd) {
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
export function mldsaVerify(pk, msg, sig, ctx = NO_CTX) {
  if (!(pk instanceof Uint8Array) || pk.length !== 32 + K * 320) return false;
  let mp;
  try { mp = mprime(msg, ctx); } catch { return false; }
  return mldsaVerifyMu(pk, shake256(concat(shake256(pk, 64), mp), 64), sig);
}

// ML-Verify_internal from μ.
export function mldsaVerifyMu(pk, mu, sig) {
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

export const addressOf = (pubHex) => 'x' + hash('xchain/address/v2/' + pubHex).slice(0, 48);
export const isAddress = (a) => typeof a === 'string' && /^x[0-9a-f]{48}$/.test(a);

// The same key as Keypair in src/crypto.mjs: SHA-512('xchain/key/v2' ‖ secret ‖ index) → 32 bytes Ed25519 + 32 bytes ML-DSA.
export class Keypair {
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
export async function verifySig(pubHex, zHex, uHex) {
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
export const memoProblem = (m) => (typeof m !== 'string' || !m.trim() || [...m].length > 140 || MEMO_BAD.test(m) ? 'a memo is 1 to 140 characters, no invisible ones' : null);

// ═════════════ 24 words (the same list as in src/words.mjs) ═════════════

let WORDS = null, INDEX = null;
export const WORDLIST_FINGERPRINT = 'ecbb8c85';
export function wordlist() {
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

export function toWords(bytes, domain = 'xchain/words/v1|') {
  wordlist();
  let bits = '';
  for (const b of bytes) bits += b.toString(2).padStart(8, '0');
  bits += sumByte(bytes, domain).toString(2).padStart(8, '0');
  return Array.from({ length: 24 }, (_, k) => WORDS[parseInt(bits.slice(k * 11, k * 11 + 11), 2)]);
}

export function nearWords(w) {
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

export const splitWords = (text) => String(text ?? '').toLowerCase().trim().split(/[^a-z]+/).filter(Boolean);

// Words → bytes. Fixes one typo by itself. Returns { bytes, fixed }.
export function fromWords(text, domain = 'xchain/words/v1|') {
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

export function splitSecret(entropy) {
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
export function combineParts(texts) {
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
export async function lockSecret(entropy, password, address) {
  const salt = randomBytes(16), iv = randomBytes(12);
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: utf8(address) }, await aesKey(password, salt), entropy);
  return { v: 1, kind: 'xchain-key', address, kdf: { alg: 'PBKDF2-SHA256', iter: ITER, salt: toHex(salt) }, iv: toHex(iv), ct: toHex(new Uint8Array(ct)) };
}
export async function unlockSecret(box, password) {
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
export async function lockSecretRaw(entropy, secret, address) {
  if (!secret || secret.length < 32) throw new Error('the key secret is too small');
  const salt = randomBytes(16), iv = randomBytes(12);
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: utf8(address) }, await rawKey(secret, salt), entropy);
  return { v: 1, kind: 'xchain-key-hw', address, salt: toHex(salt), iv: toHex(iv), ct: toHex(new Uint8Array(ct)) };
}
export async function unlockSecretRaw(box, secret) {
  if (box?.kind !== 'xchain-key-hw' || box.v !== 1) throw new Error('this is not a hardware key record');
  try {
    const pt = await subtle.decrypt({ name: 'AES-GCM', iv: fromHex(box.iv), additionalData: utf8(box.address) }, await rawKey(secret, fromHex(box.salt)), fromHex(box.ct));
    return new Uint8Array(pt);
  } catch { throw new Error('this key does not fit this account'); }
}

// ═════════════ canonical JSON, work, X ═════════════

export function canon(v) {
  if (Array.isArray(v)) return '[' + v.map(canon).join(',') + ']';
  if (v && typeof v === 'object') return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canon(v[k])).join(',') + '}';
  return JSON.stringify(v);
}
export function zeroBits(h) {
  let n = 0;
  for (const ch of h) { const v = parseInt(ch, 16); if (v === 0) { n += 4; continue; } return n + Math.clz32(v) - 28; }
  return n;
}
// Work in chunks so the page does not «freeze»; onProgress(tries)
export async function doWork(z, bits, onProgress = () => {}) {
  for (let i = 0; ; i++) {
    if (zeroBits(hash(z + ':' + i)) >= bits) return i;
    if (i % 2000 === 1999) { onProgress(i + 1); await new Promise((r) => setTimeout(r, 0)); }
  }
}

// token ranges (like src/ranges.mjs)
export function normalize(list) {
  const out = [];
  for (const r of list.map(([a, b]) => [a, b]).sort((x, y) => x[0] - y[0])) { const l = out[out.length - 1]; if (l && r[0] <= l[1] + 1) l[1] = Math.max(l[1], r[1]); else out.push(r); }
  return out;
}
export const count = (list) => list.reduce((n, [a, b]) => n + (b - a + 1), 0);
export const freeOf = (acc) => acc.unspent.filter((u) => u.final && !u.lock && !u.maturing);
export function pickUnits(unspent, n) {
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
export async function buildX(kp, { net, work, head, unspent }, to, wanted, { hold = 0, nick = null, lock = null, memo = null, source = 'free', onProgress } = {}) {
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
export async function buildUndo(kp, { net, work, target }, { onProgress } = {}) {
  const body = { v: 1, kind: 'undo', net, from: kp.pub, target, time: Date.now() };
  const z = hash(canon(body));
  return { ...body, z, u: await kp.sign(z), i: await doWork(z, work, onProgress) };
}

// Rank / service action (like makeRankOp in src/ranks.mjs)
export async function buildRankOp(kp, { net, work, op, a = {} }, { onProgress } = {}) {
  const body = { v: 1, kind: 'rank', net, from: kp.pub, op, a, time: Date.now() };
  const z = hash(canon(body));
  const u = await kp.sign(z);
  const i = await doWork(z, work, onProgress);
  return { ...body, z, u, i };
}

// Escrow deal, service token, fair randomness — the same form as a rank action (kind: escrow | token | rand)
export async function buildKindOp(kp, { net, work, kind, op, a = {} }, { onProgress } = {}) {
  const body = { v: 1, kind, net, from: kp.pub, op, a, time: Date.now() };
  const z = hash(canon(body));
  const u = await kp.sign(z);
  const i = await doWork(z, work, onProgress);
  return { ...body, z, u, i };
}

// Profile (like makeProfile in src/profile.mjs); msg — the messenger keys { x, k, relay }, or null to remove, or undefined.
export async function buildProfile(kp, { net, work, n, name = '', bio = '', commission = null, msg = undefined }, { onProgress } = {}) {
  const body = { v: 1, kind: 'profile', net, from: kp.pub, n, name, bio, commission, ...(msg !== undefined ? { msg } : {}), time: Date.now() };
  const z = hash(canon(body));
  const u = await kp.sign(z);
  const i = await doWork(z, work, onProgress);
  return { ...body, z, u, i };
}

// Proposal and vote (like makeProposal / makeBallot in src/gov.mjs)
export async function buildGovOp(kp, { net, work, kind, title, changes = {}, version = null, proposal, choice }, { onProgress } = {}) {
  const body = kind === 'proposal'
    ? { v: 1, kind: 'proposal', net, from: kp.pub, title, changes, version, time: Date.now() }
    : { v: 1, kind: 'ballot', net, from: kp.pub, proposal, choice, time: Date.now() };
  const z = hash(canon(body));
  const u = await kp.sign(z);
  const i = await doWork(z, work, onProgress);
  return { ...body, z, u, i };
}

// Guardians (like src/guard.mjs): protection settings, a guardian's second signature, recovery request and its cancel
export const cosignDigest = (kind, z) => hash(`xchain/cosign|${kind}|${z}`);
export async function cosign(kp, kind, z) { return { by: kp.pub, u: await kp.sign(cosignDigest(kind, z)) }; }
export async function buildGuard(kp, { net, work, n, guardians = [], threshold = 0, limit = null }, { onProgress } = {}) {
  const body = { v: 1, kind: 'guard', net, from: kp.pub, n, guardians: [...guardians].sort(), threshold, limit, time: Date.now() };
  const z = hash(canon(body));
  return { ...body, co: null, z, u: await kp.sign(z), i: await doWork(z, work, onProgress) };
}
export async function buildRecover({ net, work, account, to }, { onProgress } = {}) {
  const body = { v: 1, kind: 'recover', net, account, to, time: Date.now() };
  const z = hash(canon(body));
  return { ...body, sigs: [], z, i: await doWork(z, work, onProgress) };
}
// The request comes from another guardian: z must be the hash of what it says, or one would sign something else than shown.
export async function addRecoverSig(r, kp) {
  if (hash(canon({ v: r.v, kind: r.kind, net: r.net, account: r.account, to: r.to, time: r.time })) !== r.z) throw new Error('the request does not match its z');
  if (r.sigs.some((s) => s.by === kp.pub)) return r;
  return { ...r, sigs: [...r.sigs, await cosign(kp, 'recover', r.z)].sort((a, b) => (a.by < b.by ? -1 : 1)) };
}
export async function buildRCancel(kp, { net, work, target }, { onProgress } = {}) {
  const body = { v: 1, kind: 'rcancel', net, from: kp.pub, target, time: Date.now() };
  const z = hash(canon(body));
  return { ...body, z, u: await kp.sign(z), i: await doWork(z, work, onProgress) };
}

export const NICK_RE = /^[a-z0-9_]{1,32}$/;
// Reserved nicks come from the node as hashes «h:…» (src/nick.mjs nickHash); older nodes send plain nicks — both work.
export const nickHash = (nick) => 'h:' + hash('xchain/nick/v1|' + nick).slice(0, 32);
export const isReserved = (nick, list = []) => list.includes(nick) || list.includes(nickHash(nick));
export const nickExtra = (name, w = { short: 8, mid: 4, long: 0 }) => (name.length <= 2 ? w.short : name.length <= 5 ? w.mid : w.long);
