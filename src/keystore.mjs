// xchain · wallet key storage
//
// The wallet secret is 32 random bytes (256 bits: even a quantum search gets only 2^128 tries). From it:
//   • the hybrid Ed25519 + ML-DSA-87 key (see crypto.mjs)
//   • the recovery code:  55 base32 characters (secret + 2 checksum bytes), 11 groups of 5
//
// The wallet file (keystore/<name>.json) keeps the secret ENCRYPTED:
//   password → scrypt (N=2^17, r=8, p=1) → 256-bit key → AES-256-GCM
//   the wallet address is the cipher's «additional data»: the file cannot be silently swapped for someone else's.
// Only the name and the address stay open (to see the balance without the password).

import { randomBytes, scryptSync, createCipheriv, createDecipheriv, createHash, timingSafeEqual } from 'node:crypto';
import { readFileSync, readdirSync, existsSync, mkdirSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { Keypair } from './crypto.mjs';
import { writeSecret } from './secretfile.mjs';

const ENTROPY_BYTES = 32;
const CODE_BYTES = ENTROPY_BYTES + 2;                   // + checksum
const CODE_CHARS = Math.ceil((CODE_BYTES * 8) / 5);     // 55
const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'; // Crockford base32: no I, L, O, U
// Audit: N was 2^15; the current recommendation (OWASP) is 2^17. Old files open with their own N.
const SCRYPT = { N: 2 ** 17, r: 8, p: 1, maxmem: 256 * 1024 * 1024 };
const NAME_RE = /^[a-z0-9_-]{1,32}$/i;
export const MIN_PASSWORD = 8;

export const newEntropy = () => randomBytes(ENTROPY_BYTES);

// ───────────── key from the secret ─────────────

export function keypairFromEntropy(entropy, name, index = 0) {
  return new Keypair(name, entropy, index);
}

// ───────────── recovery code ─────────────

const checksum = (entropy) => createHash('sha384').update('xchain/recovery/v2').update(entropy).digest().subarray(0, 2);

export function toRecoveryCode(entropy) {
  const bytes = Buffer.concat([entropy, checksum(entropy)]); // 34 bytes = 272 bits
  let bits = '';
  for (const b of bytes) bits += b.toString(2).padStart(8, '0');
  while (bits.length % 5) bits += '0';
  let out = '';
  for (let k = 0; k < bits.length; k += 5) out += ALPHABET[parseInt(bits.slice(k, k + 5), 2)];
  return out.match(/.{1,5}/g).join('-');
}

export function fromRecoveryCode(code) {
  const clean = String(code ?? '').toUpperCase().replace(/[\s-]/g, '').replace(/[IL]/g, '1').replace(/O/g, '0');
  if (clean.length !== CODE_CHARS) throw new Error(`the code must have ${CODE_CHARS} characters, got ${clean.length}`);
  let bits = '';
  for (const ch of clean) {
    const v = ALPHABET.indexOf(ch);
    if (v < 0) throw new Error(`invalid character «${ch}» in the code`);
    bits += v.toString(2).padStart(5, '0');
  }
  const bytes = Buffer.alloc(CODE_BYTES);
  for (let k = 0; k < CODE_BYTES; k++) bytes[k] = parseInt(bits.slice(k * 8, k * 8 + 8), 2);
  const entropy = bytes.subarray(0, ENTROPY_BYTES);
  if (!timingSafeEqual(bytes.subarray(ENTROPY_BYTES), checksum(entropy))) throw new Error('the code fails its checksum: check the characters');
  return Buffer.from(entropy);
}

// ───────────── encryption ─────────────

function encrypt(entropy, password, address) {
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = scryptSync(password.normalize('NFC'), salt, 32, SCRYPT);
  const c = createCipheriv('aes-256-gcm', key, iv);
  c.setAAD(Buffer.from(address));
  const ct = Buffer.concat([c.update(entropy), c.final()]);
  return { kdf: 'scrypt', N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p, salt: salt.toString('hex'), cipher: 'aes-256-gcm', iv: iv.toString('hex'), ct: ct.toString('hex'), tag: c.getAuthTag().toString('hex') };
}

function decrypt(file, password) {
  const key = scryptSync(password.normalize('NFC'), Buffer.from(file.crypto.salt, 'hex'), 32, { N: file.crypto.N, r: file.crypto.r, p: file.crypto.p, maxmem: SCRYPT.maxmem });
  const d = createDecipheriv('aes-256-gcm', key, Buffer.from(file.crypto.iv, 'hex'));
  d.setAAD(Buffer.from(file.address));
  d.setAuthTag(Buffer.from(file.crypto.tag, 'hex'));
  try {
    return Buffer.concat([d.update(Buffer.from(file.crypto.ct, 'hex')), d.final()]);
  } catch {
    throw new Error('wrong password (or the wallet file is damaged)');
  }
}

// ───────────── storage on disk ─────────────

export class Keystore {
  constructor(dir) {
    this.dir = dir;
  }

  #path(name) {
    if (!NAME_RE.test(name)) throw new Error(`bad wallet name: ${name} (latin letters, digits, - _)`);
    return join(this.dir, `${name}.json`);
  }

  has(name) {
    return existsSync(this.#path(name));
  }

  // Create a wallet from a secret and a password. Returns { address, code }.
  create(name, entropy, password, { overwrite = false } = {}) {
    if (typeof password !== 'string' || password.length < MIN_PASSWORD) throw new Error(`the password must be at least ${MIN_PASSWORD} characters`);
    if (this.has(name) && !overwrite) throw new Error(`wallet «${name}» already exists`);
    const kp = keypairFromEntropy(entropy, name);
    const file = { v: 1, name, address: kp.address, pub: kp.pub, index: 0, crypto: encrypt(entropy, password, kp.address), created: new Date().toISOString() };
    mkdirSync(this.dir, { recursive: true });
    writeSecret(this.#path(name), JSON.stringify(file, null, 2));
    return { address: kp.address, code: toRecoveryCode(entropy) };
  }

  info(name) {
    const p = this.#path(name);
    if (!existsSync(p)) throw new Error(`no wallet «${name}» (node wallet.mjs list)`);
    return JSON.parse(readFileSync(p, 'utf8'));
  }

  // Unlock: password → secret → key. We check that the address matches the file.
  unlock(name, password) {
    const file = this.info(name);
    const entropy = decrypt(file, password);
    const kp = keypairFromEntropy(entropy, name, file.index ?? 0);
    if (kp.address !== file.address) throw new Error('the wallet file is damaged: the address does not match');
    return { kp, entropy };
  }

  list() {
    if (!existsSync(this.dir)) return [];
    return readdirSync(this.dir)
      .filter((f) => f.endsWith('.json'))
      .map((f) => {
        try {
          const { name, address } = JSON.parse(readFileSync(join(this.dir, f), 'utf8'));
          return { name, address };
        } catch {
          return null;
        }
      })
      .filter(Boolean)
      .sort((a, b) => a.name.localeCompare(b.name, 'en', { numeric: true }));
  }

  remove(name) {
    rmSync(this.#path(name), { force: true });
  }
}
