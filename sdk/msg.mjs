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

import * as C from './xcrypto.mjs';
import { mlkemKeygen, mlkemEncaps, mlkemDecaps, MLKEM_EK, MLKEM_CT } from './mlkem.mjs';

const subtle = globalThis.crypto.subtle;
const X_PKCS8 = C.fromHex('302e020100300506032b656e04220420');
const BUCKETS = [1024, 4096, 16384, 65536];
export const MAX_TEXT = 60_000;
const b64 = (u8) => (typeof Buffer !== 'undefined' ? Buffer.from(u8).toString('base64') : btoa(String.fromCharCode(...u8)));
const unb64 = (s) => (typeof Buffer !== 'undefined' ? new Uint8Array(Buffer.from(s, 'base64')) : Uint8Array.from(atob(s), (c) => c.charCodeAt(0)));

export const mailboxOf = (xHex) => C.hash('xchain/mailbox/v1|' + xHex).slice(0, 32);

// The messenger keys of an account, from its secret (the same 24 words give the same keys on every device).
export async function msgKeysFrom(entropy) {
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
export async function seal(recipient, payload) {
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
export async function open(keys, box) {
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
export async function signMessage(kp, { to, text, reply = null, t = Date.now() }) {
  if (typeof text !== 'string' || !text.trim() || text.length > MAX_TEXT) throw new Error(`a message is 1–${MAX_TEXT} characters`);
  const inner = { v: 1, kind: 'xchain/msg', from: kp.pub, to, t, id: C.toHex(C.randomBytes(16)), text, reply };
  return { inner, sig: await kp.sign(C.hash(C.canon(inner))) };
}

// Check the signature inside an opened box: returns { from: address, ... } or throws.
export async function verifyMessage(payload, myAddress) {
  const { inner, sig } = payload ?? {};
  if (!inner || inner.v !== 1 || inner.kind !== 'xchain/msg' || typeof inner.from !== 'string' || typeof sig !== 'string') throw new Error('not a message');
  if (inner.to !== myAddress) throw new Error('this message was meant for another address'); // a forwarded box
  if (!(await C.verifySig(inner.from, C.hash(C.canon(inner)), sig))) throw new Error('the signature is not valid');
  return { from: C.addressOf(inner.from), to: inner.to, t: inner.t, id: inner.id, text: inner.text, reply: inner.reply ?? null };
}

// ───────────── relay requests ─────────────

export const putDigest = (mailbox, box) => C.hash('xchain/relay-put/v1|' + mailbox + '|' + C.hash(C.canon(box)));
export const authDigest = (mailbox, t, what) => C.hash(`xchain/relay-auth/v1|${what}|${mailbox}|${t}`);

export async function authFor(kp, mailbox, what, t = Date.now()) {
  return { mailbox, address: C.addressOf(kp.pub), pub: kp.pub, t, sig: await kp.sign(authDigest(mailbox, t, what)) };
}

// ───────────── a client any site or app can use ─────────────
// new MsgClient({ node: 'https://node.example' })  — or { req(path, body) } to reuse an existing node connection.
// kp — the account's keypair (SDK Keypair: has .pub, .entropy, .sign). Nothing secret leaves the device.
export class MsgClient {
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

export { MLKEM_EK };
