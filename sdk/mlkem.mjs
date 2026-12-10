// xchain SDK · ML-KEM-1024 (FIPS 203) in plain JavaScript, for browsers (WebCrypto has no ML-KEM).
// No dependencies. Checked against Node's own ML-KEM-1024 in test (sdk/mlkem.test.mjs): the same keys from the same
// seed, and secrets agree both ways.
//
//   const { ek, dk } = mlkemKeygen(seed64)        seed64 = d ‖ z (64 bytes); ek 1568 bytes, dk 3168 bytes
//   const { key, ct } = mlkemEncaps(ek, m32?)     key 32 bytes, ct 1568 bytes (m32 — only for tests)
//   const key = mlkemDecaps(dk, ct)               the same 32 bytes (or a pseudo-random key if ct was changed)

const Q = 3329, N = 256, K = 4, ETA1 = 2, ETA2 = 2, DU = 11, DV = 5;
export const MLKEM_EK = 384 * K + 32;          // 1568
export const MLKEM_DK = 768 * K + 96;          // 3168
export const MLKEM_CT = 32 * (DU * K + DV);    // 1568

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
export const sha3_256 = (m) => new Keccak(136, 0x06).update(m).read(32);
export const sha3_512 = (m) => new Keccak(72, 0x06).update(m).read(64);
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

export function mlkemKeygen(seed = rand(64)) {
  if (!(seed instanceof Uint8Array) || seed.length !== 64) throw new Error('ML-KEM seed: 64 bytes (d ‖ z)');
  const d = seed.subarray(0, 32), z = seed.subarray(32, 64);
  const { ek, dk } = pkeKeygen(d);
  return { ek, dk: cat(dk, ek, H(ek), z) };
}

// The encapsulation key check of FIPS 203 (§7.2): every coefficient must be < q.
export function mlkemCheckEk(ek) {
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
export function mlkemCheckDk(dk) {
  if (!(dk instanceof Uint8Array) || dk.length !== MLKEM_DK) return false;
  const h = H(dk.subarray(384 * K, 768 * K + 32)), stored = dk.subarray(768 * K + 32, 768 * K + 64);
  let diff = 0;
  for (let i = 0; i < 32; i++) diff |= h[i] ^ stored[i];
  return diff === 0;
}

export function mlkemEncaps(ek, m = rand(32)) {
  if (!mlkemCheckEk(ek)) throw new Error('bad ML-KEM-1024 encapsulation key');
  const [key, r] = G(cat(m, H(ek)));
  return { key: Uint8Array.from(key), ct: pkeEncrypt(ek, m, r) };
}

export function mlkemDecaps(dk, ct) {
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
