// xchain · connections between nodes (TCP over the internet, encrypted channel)
//
// Protocol xchain/3:
//   1. Both sides send HELLO in the clear: network, name, address for others, ephemeral X25519 and ML-KEM-1024 keys,
//      the node's permanent identity key (Ed25519).
//   2. Each encapsulates a secret to the peer's ML-KEM key (KEM). Channel key = HKDF(X25519 ‖ both ML-KEM secrets,
//      salt = fingerprint of both HELLOs): to eavesdrop you must break both the classical and the post-quantum part.
//   3. After that everything is encrypted with AES-256-GCM (separate key and counter per direction). The first encrypted message is AUTH:
//      a signature of the handshake fingerprint with the identity key — a peer cannot be swapped in the middle.
//   peer id = the first 16 hex of SHA-256 of its identity key (not the name it gave itself).
//
// Node identity ↔ validator key (November 2026): a node with a validator key sends VALID right after AUTH —
// a signature by the validator key (hybrid Ed25519 + ML-DSA-87) over «network + this node's identity key».
// The peer checks it and knows for sure: this very validator is on the other end (not just anyone calling itself «node1»).
// The signature is bound to the identity key, so someone else's VALID cannot be forwarded — AUTH proves the identity key is theirs.
//
// Protection from eclipse and flooding: ≤ 64 connections, ≤ 4 incoming from one IP (except localhost), bootstrap nodes
// are always on the dial list, outgoing ≥ 8, known addresses ≤ 256, handshake ≤ 8 s.
//
// Events:  'peer:up' (peer)   'peer:down' (peer, why)   'msg' (peer, msg)   'log' (text)

import net from 'node:net';
import { EventEmitter } from 'node:events';
import { existsSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import {
  generateKeyPairSync, createPublicKey, createPrivateKey, diffieHellman, encapsulate, decapsulate,
  hkdfSync, createHash, createCipheriv, createDecipheriv, sign, verify,
} from 'node:crypto';
import { encode, FrameReader, PROTO } from './wire.mjs';
import { hash, verifySig, isPub, isHex } from './crypto.mjs';

// What a validator signs to bind the node's identity key to itself.
export const nodeClaimZ = (netId, idPub) => hash(`xchain/node-id/v1|${netId}|${Buffer.from(idPub).toString('hex')}`);

const MAX_KNOWN = 256;
const MAX_SOCKETS = 64;
const MAX_PER_IP = 4;
const WANT_OUT = 8;
const NAME_RE = /^[a-z0-9_.-]{1,32}$/i;
const X_SPKI = Buffer.from('302a300506032b656e032100', 'hex');
const ED_SPKI = Buffer.from('302a300506032b6570032100', 'hex');

export const parseAddr = (a) => {
  if (Number.isInteger(a)) return a > 0 && a < 65536 ? { host: '127.0.0.1', port: a, key: `127.0.0.1:${a}` } : null;
  const m = /^([a-z0-9.-]{1,253}|\[[0-9a-f:]+\]):(\d{1,5})$/i.exec(String(a ?? '').trim());
  if (!m) return null;
  const port = Number(m[2]);
  if (!(port > 0 && port < 65536)) return null;
  const host = m[1].replace(/^\[|\]$/g, '');
  return { host, port, key: `${m[1].toLowerCase()}:${port}` };
};
// A public node API others may call: https only, a plain host name, an optional port, nothing else.
export const isApiUrl = (u) => typeof u === 'string' && u.length <= 120 && /^https:\/\/[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+(:\d{1,5})?\/?$/i.test(u);
const sha = (b) => createHash('sha256').update(b).digest();
const local = (ip) => /^(127\.|::1$|::ffff:127\.)/.test(ip ?? '');

// Node identity key: Ed25519, kept next to the node's data.
function loadIdentity(file) {
  if (file && existsSync(file)) {
    const o = JSON.parse(readFileSync(file, 'utf8'));
    const privateKey = createPrivateKey({ key: Buffer.from(o.pkcs8, 'base64'), format: 'der', type: 'pkcs8' });
    return { privateKey, pub: createPublicKey(privateKey).export({ type: 'spki', format: 'der' }).subarray(-32) };
  }
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  if (file) {
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, JSON.stringify({ pkcs8: privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64') }));
  }
  return { privateKey, pub: publicKey.export({ type: 'spki', format: 'der' }).subarray(-32) };
}
export const peerIdOf = (idPub) => sha(idPub).toString('hex').slice(0, 16);

export class P2P extends EventEmitter {
  constructor({ id, port, netId, bootstrap = [], host = '127.0.0.1', announce = null, identityFile = null, api = null }) {
    super();
    // Optional extras in HELLO (older nodes ignore unknown fields; AUTH signs the whole HELLO, so they cannot be swapped):
    //   caps — what this node can do beyond the base protocol ('rel/1': it shares signed releases, src/update.mjs);
    //   api  — the node's public HTTPS API, so wallets can find more nodes than the one they started with.
    this.caps = ['rel/1'];
    this.api = isApiUrl(api) ? api.replace(/\/+$/, '') : null;
    this.name = id;
    this.port = port;
    this.host = host;
    this.netId = netId;
    this.identity = loadIdentity(identityFile);
    this.id = peerIdOf(this.identity.pub);
    this.claim = null;        // { pub, u } — validator key signature over the identity key (bindValidator)
    this.announce = announce ? parseAddr(announce)?.key ?? null : host === '127.0.0.1' ? `127.0.0.1:${port}` : null;
    this.seeds = new Set(bootstrap.map(parseAddr).filter(Boolean).map((a) => a.key).filter((k) => k !== this.announce));
    this.known = new Set(this.seeds);
    this.peers = new Map();   // id → peer
    this.dialing = new Set();
    this.byIp = new Map();
    this.sockets = 0;
    this.online = true;
  }

  start() {
    this.server = net.createServer((sock) => this.#attach(sock, null));
    this.server.on('error', (e) => this.emit('log', `⚠ TCP server: ${e.message}`));
    this.server.listen(this.port, this.host);
    this.timer = setInterval(() => this.#maintain(), 2000);
    this.#maintain();
  }

  stop() {
    clearInterval(this.timer);
    this.server?.close();
    for (const p of [...this.peers.values()]) this.#drop(p);
  }

  setOnline(on) {
    this.online = on;
    if (!on) for (const p of [...this.peers.values()]) this.#drop(p, 'the node went offline');
    else this.#maintain();
  }

  send(peer, msg) {
    if (peer.dropped || !peer.sock.writable) return;
    if (!peer.tx) return peer.sock.write(encode(msg));
    const body = Buffer.from(JSON.stringify(msg), 'utf8');
    const iv = Buffer.alloc(12);
    iv.writeBigUInt64BE(peer.tx.n++, 4);
    const c = createCipheriv('aes-256-gcm', peer.tx.key, iv);
    const ct = Buffer.concat([c.update(body), c.final(), c.getAuthTag()]);
    const head = Buffer.alloc(4);
    head.writeUInt32BE(ct.length);
    peer.sock.write(Buffer.concat([head, ct]));
  }

  broadcast(msg, except = null) {
    for (const p of this.peers.values()) if (p !== except) this.send(p, msg);
  }

  // A node with a validator key: kp.sign(z) — once on start.
  bindValidator(kp) {
    this.claim = { pub: kp.pub, u: kp.sign(nodeClaimZ(this.netId, this.identity.pub)) };
  }

  // Connected peers that announced a capability.
  peersWith(cap) { return [...this.peers.values()].filter((p) => p.authed && !p.dropped && p.caps?.includes(cap)); }

  strike(peer, why) {
    if (++peer.strikes >= 10) this.#drop(peer, `too many bad messages (${why})`);
  }

  // Every 2 s: bootstrap nodes — always; others — while outgoing is below WANT_OUT. Ping the existing ones.
  #maintain() {
    if (!this.online) return;
    const connected = new Set([...this.peers.values()].map((p) => p.addr).filter(Boolean));
    const out = [...this.peers.values()].filter((p) => p.outbound).length;
    for (const a of this.seeds) if (!connected.has(a) && !this.dialing.has(a)) this.#dial(a);
    let budget = WANT_OUT - out - this.dialing.size;
    for (const a of this.known) {
      if (budget <= 0) break;
      if (this.seeds.has(a) || connected.has(a) || this.dialing.has(a) || a === this.announce) continue;
      this.#dial(a); budget--;
    }
    const now = Date.now();
    for (const p of [...this.peers.values()]) {
      if (now - p.alive > 15_000) this.#drop(p, 'silent for over 15 s');
      else this.send(p, { t: 'PING' });
    }
  }

  #dial(key) {
    const a = parseAddr(key);
    if (!a) { this.known.delete(key); return; }
    this.dialing.add(key);
    const sock = net.connect(a.port, a.host);
    sock.setTimeout(8000, () => sock.destroy());
    sock.on('error', () => {});
    sock.once('close', () => this.dialing.delete(key));
    sock.once('connect', () => { sock.setTimeout(0); this.dialing.delete(key); this.#attach(sock, key); });
  }

  #attach(sock, dialKey) {
    if (!this.online) return sock.destroy();
    const ip = sock.remoteAddress;
    if (this.sockets >= MAX_SOCKETS) return sock.destroy();
    if (!dialKey && !local(ip) && (this.byIp.get(ip) ?? 0) >= MAX_PER_IP) return sock.destroy();
    this.sockets++;
    this.byIp.set(ip, (this.byIp.get(ip) ?? 0) + 1);
    sock.once('close', () => { this.sockets--; const n = (this.byIp.get(ip) ?? 1) - 1; if (n > 0) this.byIp.set(ip, n); else this.byIp.delete(ip); });

    const x = generateKeyPairSync('x25519');
    const k = generateKeyPairSync('ml-kem-1024');
    const peer = {
      sock, ip, id: null, name: null, addr: dialKey, port: null, outbound: dialKey !== null, alive: Date.now(), strikes: 0, dropped: false,
      eph: { x, k }, hello: null, myHello: null, ssOut: null, ssIn: null, tx: null, rx: null, authed: false,
    };
    const reader = new FrameReader((m) => this.#onPlain(peer, m), (e) => this.#drop(peer, e.message), (buf) => this.#onSealed(peer, buf), () => Boolean(peer.rx));
    sock.on('data', (c) => reader.push(c));
    sock.on('close', () => this.#drop(peer));
    sock.on('error', () => {});
    peer.myHello = {
      t: 'HELLO', proto: PROTO, net: this.netId, name: this.name, addr: this.announce,
      x: x.publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('base64'),
      k: k.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
      id: this.identity.pub.toString('base64'),
      caps: this.caps, ...(this.api ? { api: this.api } : {}),
    };
    this.send(peer, peer.myHello);
    peer.timer = setTimeout(() => { if (!peer.authed) this.#drop(peer, 'handshake not finished in 8 s'); }, 8000);
  }

  // Frames in the clear: only HELLO and KEM.
  #onPlain(peer, m) {
    if (peer.dropped) return;
    peer.alive = Date.now();
    if (m.t === 'HELLO' && !peer.hello) {
      if (m.proto !== PROTO) return this.#drop(peer, `another protocol: ${m.proto}`);
      if (m.net !== this.netId) return this.#drop(peer, 'another network (different genesis)');
      if (typeof m.name !== 'string' || !NAME_RE.test(m.name) || typeof m.x !== 'string' || typeof m.k !== 'string' || typeof m.id !== 'string') return this.#drop(peer, 'bad HELLO');
      if (m.addr !== null && !parseAddr(m.addr)) return this.#drop(peer, 'bad address in HELLO');
      try {
        const xPub = Buffer.from(m.x, 'base64'), idPub = Buffer.from(m.id, 'base64');
        if (xPub.length !== 32 || idPub.length !== 32) throw new Error();
        peer.hello = m;
        peer.idPub = idPub;
        peer.dh = diffieHellman({ privateKey: peer.eph.x.privateKey, publicKey: createPublicKey({ key: Buffer.concat([X_SPKI, xPub]), format: 'der', type: 'spki' }) });
        const theirKem = createPublicKey({ key: Buffer.from(m.k, 'base64'), format: 'der', type: 'spki' });
        const { sharedKey, ciphertext } = encapsulate(theirKem);
        peer.ssOut = sharedKey;
        this.send(peer, { t: 'KEM', ct: ciphertext.toString('base64') });
      } catch { return this.#drop(peer, 'bad key in HELLO'); }
      if (peerIdOf(peer.idPub) === this.id) { if (peer.addr) { this.known.delete(peer.addr); this.seeds.delete(peer.addr); } return this.#drop(peer); }
      return this.#maybeKeys(peer);
    }
    if (m.t === 'KEM' && peer.hello && !peer.ssIn) {
      try { peer.ssIn = decapsulate(peer.eph.k.privateKey, Buffer.from(String(m.ct), 'base64')); } catch { return this.#drop(peer, 'bad KEM'); }
      return this.#maybeKeys(peer);
    }
    this.#drop(peer, 'plain message outside the handshake');
  }

  #maybeKeys(peer) {
    if (!peer.hello || !peer.ssOut || !peer.ssIn || peer.tx) return;
    const low = peer.myHello.x < peer.hello.x; // am I the «lower» side?
    const hl = JSON.stringify(low ? peer.myHello : peer.hello), hh = JSON.stringify(low ? peer.hello : peer.myHello);
    peer.transcript = sha(Buffer.from(hl + '\n' + hh));
    const ssLow = low ? peer.ssOut : peer.ssIn, ssHigh = low ? peer.ssIn : peer.ssOut;
    const okm = Buffer.from(hkdfSync('sha256', Buffer.concat([peer.dh, ssLow, ssHigh]), peer.transcript, Buffer.from('xchain/p2p/v3'), 64));
    const kLH = okm.subarray(0, 32), kHL = okm.subarray(32, 64);
    peer.tx = { key: low ? kLH : kHL, n: 0n };
    peer.rx = { key: low ? kHL : kLH, n: 0n };
    peer.role = low ? 'low' : 'high';
    delete peer.eph; delete peer.dh; delete peer.ssOut; delete peer.ssIn;
    this.send(peer, { t: 'AUTH', sig: sign(null, Buffer.concat([peer.transcript, Buffer.from(peer.role)]), this.identity.privateKey).toString('base64') });
  }

  #onSealed(peer, buf) {
    if (peer.dropped) return;
    if (buf.length < 17) return this.#drop(peer, 'short frame');
    const iv = Buffer.alloc(12);
    iv.writeBigUInt64BE(peer.rx.n++, 4);
    let m;
    try {
      const d = createDecipheriv('aes-256-gcm', peer.rx.key, iv);
      d.setAuthTag(buf.subarray(buf.length - 16));
      const pt = Buffer.concat([d.update(buf.subarray(0, buf.length - 16)), d.final()]);
      m = JSON.parse(pt.toString('utf8'));
    } catch { return this.#drop(peer, 'frame does not decrypt (tampering?)'); }
    if (!m || typeof m.t !== 'string') return this.#drop(peer, 'message without a type');
    peer.alive = Date.now();

    if (!peer.authed) {
      if (m.t !== 'AUTH') return this.#drop(peer, 'no AUTH');
      const theirRole = peer.role === 'low' ? 'high' : 'low';
      let ok = false;
      try { ok = verify(null, Buffer.concat([peer.transcript, Buffer.from(theirRole)]), createPublicKey({ key: Buffer.concat([ED_SPKI, peer.idPub]), format: 'der', type: 'spki' }), Buffer.from(String(m.sig), 'base64')); } catch { ok = false; }
      if (!ok) return this.#drop(peer, 'handshake signature is not valid');
      clearTimeout(peer.timer);
      peer.authed = true;
      peer.id = peerIdOf(peer.idPub);
      peer.name = peer.hello.name;
      peer.caps = Array.isArray(peer.hello.caps) ? peer.hello.caps.filter((c) => typeof c === 'string').slice(0, 16) : [];
      peer.api = isApiUrl(peer.hello.api) ? peer.hello.api.replace(/\/+$/, '') : null;
      if (peer.hello.addr) peer.addr = peer.addr ?? peer.hello.addr;
      peer.port = parseAddr(peer.addr)?.port ?? null;
      const existing = this.peers.get(peer.id);
      if (existing) {
        const preferred = this.id < peer.id ? this.id : peer.id;
        const opener = (p) => (p.outbound ? this.id : p.id);
        if (opener(peer) === preferred && opener(existing) !== preferred) { existing.replaced = true; this.#drop(existing); }
        else { peer.duplicate = true; return this.#drop(peer); }
      }
      this.peers.set(peer.id, peer);
      if (peer.hello.addr && this.known.size < MAX_KNOWN) this.known.add(parseAddr(peer.hello.addr).key);
      this.send(peer, { t: 'PEERS', addrs: [...this.known, ...(this.announce ? [this.announce] : [])].slice(0, 64) });
      if (this.claim) this.send(peer, { t: 'VALID', ...this.claim });
      this.emit('peer:up', peer);
      return;
    }

    switch (m.t) {
      case 'PING': return this.send(peer, { t: 'PONG' });
      case 'PONG': return;
      case 'AUTH': return this.strike(peer, 'repeated AUTH');
      case 'VALID': {
        if (peer.validator) return;
        if (!isPub(m.pub) || typeof m.u !== 'string' || !isHex(m.u, m.u.length) || m.u.length > 20000) return this.strike(peer, 'bad VALID');
        if (!verifySig(m.pub, nodeClaimZ(this.netId, peer.idPub), m.u)) return this.strike(peer, 'VALID: signed by another identity key');
        peer.validator = m.pub;
        this.emit('peer:validator', peer);
        return;
      }
      case 'PEERS':
        if (!Array.isArray(m.addrs)) return this.strike(peer, 'bad PEERS');
        for (const a of m.addrs.slice(0, 64)) {
          const p = parseAddr(a);
          if (p && p.key !== this.announce && this.known.size < MAX_KNOWN) this.known.add(p.key);
        }
        return;
      default:
        this.emit('msg', peer, m);
    }
  }

  #drop(peer, why) {
    if (peer.dropped) return;
    peer.dropped = true;
    clearTimeout(peer.timer);
    peer.sock.destroy();
    if (peer.id && this.peers.get(peer.id) === peer) {
      this.peers.delete(peer.id);
      if (!peer.replaced) this.emit('peer:down', peer, why);
    } else if (why && !peer.duplicate) {
      this.emit('log', `⚠ connection refused: ${why}`);
    }
  }
}
