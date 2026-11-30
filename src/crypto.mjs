// xchain · cryptography (resistant to quantum computers)
// Only the built-in Node.js module (OpenSSL 3.5+). No third-party libraries.
//
//   hash       SHA-384 — fingerprints, addresses, seals (CNSA 2.0 level)
//   signature  HYBRID Ed25519 + ML-DSA-87 (FIPS 204, the highest NIST level)
//              valid only when BOTH are valid: forging one means breaking both classical
//              and post-quantum cryptography. Ed25519 is insurance in case a flaw is ever found
//              in the newer ML-DSA; ML-DSA is insurance against a quantum computer.
//
// Key = 32 bytes of secret (256 bits) → SHA-512 → 32 bytes for Ed25519 + 32 bytes for ML-DSA.
// The same secret always gives the same keys — wallet recovery relies on this.

import { createHash, randomBytes, sign, verify, createPublicKey, createPrivateKey } from 'node:crypto';

export const HASH_HEX = 96; // SHA-384
export const hash = (s) => createHash('sha384').update(s).digest('hex');

// Canonical JSON: sorted keys → the same data always gives the same hash.
export function canon(v) {
  if (Array.isArray(v)) return '[' + v.map(canon).join(',') + ']';
  if (v && typeof v === 'object') {
    return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canon(v[k])).join(',') + '}';
  }
  return JSON.stringify(v);
}

export const isHex = (s, len) => typeof s === 'string' && s.length === len && /^[0-9a-f]+$/.test(s);
export const isHash = (h) => isHex(h, HASH_HEX);

// ───────────── sizes ─────────────

const ED_PUB = 32, ED_SIG = 64;
const ML_PUB = 2592, ML_SIG = 4627; // ML-DSA-87
export const PUB_HEX = 2 * (ED_PUB + ML_PUB);
export const SIG_HEX = 2 * (ED_SIG + ML_SIG);
export const isPub = (p) => isHex(p, PUB_HEX);

// DER wrappers to turn «bare» bytes into Node key objects.
const ED_SPKI = Buffer.from('302a300506032b6570032100', 'hex');
const ED_PKCS8 = Buffer.from('302e020100300506032b657004220420', 'hex');
const ML_SPKI = Buffer.from('30820a32300b060960864801650304031303820a2100', 'hex');
// PKCS#8 for ML-DSA-87 with only the 32-byte seed (FIPS 204 KeyGen from ξ)
const ML_PKCS8 = Buffer.from('3034020100300b0609608648016503040313042280' + '20', 'hex');

// Address = x + the first 48 characters of the public key's hash (192 bits).
export const ADDRESS_HEX = 48;
export const addressOf = (pub) => 'x' + hash('xchain/address/v2/' + pub).slice(0, ADDRESS_HEX);
export const isAddress = (a) => typeof a === 'string' && a.length === ADDRESS_HEX + 1 && /^x[0-9a-f]+$/.test(a);

export class Keypair {
  // entropy — 32 bytes of secret; index — account number within one secret.
  constructor(name, entropy = randomBytes(32), index = 0) {
    this.name = name;
    this.entropy = Buffer.from(entropy);
    if (this.entropy.length !== 32) throw new Error('a key secret must be 32 bytes');
    const seed = createHash('sha512').update('xchain/key/v2').update(this.entropy).update(String(index)).digest();
    this.edKey = createPrivateKey({ key: Buffer.concat([ED_PKCS8, seed.subarray(0, 32)]), format: 'der', type: 'pkcs8' });
    this.mlKey = createPrivateKey({ key: Buffer.concat([ML_PKCS8, seed.subarray(32, 64)]), format: 'der', type: 'pkcs8' });
    const edPub = createPublicKey(this.edKey).export({ type: 'spki', format: 'der' }).subarray(-ED_PUB);
    const mlPub = createPublicKey(this.mlKey).export({ type: 'spki', format: 'der' }).subarray(ML_SPKI.length);
    this.pub = Buffer.concat([edPub, mlPub]).toString('hex');
    this.address = addressOf(this.pub);
  }

  sign(zHex) {
    const m = Buffer.from(zHex, 'hex');
    return sign(null, m, this.edKey).toString('hex') + sign(null, m, this.mlKey).toString('hex');
  }

  exportSecret() {
    return { v: 2, name: this.name, address: this.address, entropy: this.entropy.toString('hex') };
  }

  static fromSecret(o) {
    if (!o || typeof o.entropy !== 'string') throw new Error('old key format — create the network again (node cli.mjs init)');
    return new Keypair(o.name, Buffer.from(o.entropy, 'hex'));
  }
}

// Valid only when both signatures are valid.
export function verifySig(pub, zHex, uHex) {
  if (!isPub(pub) || !isHash(zHex) || !isHex(uHex, SIG_HEX)) return false;
  try {
    const m = Buffer.from(zHex, 'hex');
    const edPub = createPublicKey({ key: Buffer.concat([ED_SPKI, Buffer.from(pub.slice(0, 2 * ED_PUB), 'hex')]), format: 'der', type: 'spki' });
    const mlPub = createPublicKey({ key: Buffer.concat([ML_SPKI, Buffer.from(pub.slice(2 * ED_PUB), 'hex')]), format: 'der', type: 'spki' });
    return verify(null, m, edPub, Buffer.from(uHex.slice(0, 2 * ED_SIG), 'hex'))
      && verify(null, m, mlPub, Buffer.from(uHex.slice(2 * ED_SIG), 'hex'));
  } catch {
    return false;
  }
}
