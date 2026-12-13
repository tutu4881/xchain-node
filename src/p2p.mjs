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
// Places, addresses and limits:
//   • places: ≤ 48 incoming (≤ 4 from one IP), the rest of the 64 are kept for connections this node opens. When the
//     incoming places are full, a new connection takes the place of one that is neither a validator nor long connected;
//   • an address counts as connected only when THIS node dialed it and knows which identity answers there;
//   • addresses heard from peers must be public, are forgotten after 5 failed tries, and never push out an address that
//     worked. Addresses that worked are kept on disk, so a restart does not depend on the bootstrap nodes alone;
//   • a peer that does not read what it asked for is dropped before it fills the memory;
//   • an error while handling a message drops that peer, not the node.
//
// Events:  'peer:up' (peer)   'peer:down' (peer, why)   'msg' (peer, msg)   'log' (text)

import net from 'node:net';
import { EventEmitter } from 'node:events';
import { existsSync, readFileSync, writeFileSync, mkdirSync, renameSync } from 'node:fs';
import { lookup } from 'node:dns';
import { dirname } from 'node:path';
import {
  generateKeyPairSync, createPublicKey, createPrivateKey, diffieHellman, encapsulate, decapsulate,
  hkdfSync, createHash, createCipheriv, createDecipheriv, sign, verify,
} from 'node:crypto';
import { encode, parseJson, FrameReader, PROTO, MAX_FRAME, MAX_PLAIN } from './wire.mjs';
import { hash, verifySig, isPub, isHex } from './crypto.mjs';

// What a validator signs to bind the node's identity key to itself.
export const nodeClaimZ = (netId, idPub) => hash(`xchain/node-id/v1|${netId}|${Buffer.from(idPub).toString('hex')}`);

const MAX_KNOWN = 256;
const MAX_PER_HOST = 4;      // known addresses of one host
const MAX_SOCKETS = 64;
const MAX_IN = 48;           // incoming; the rest is for connections this node opens
const MAX_PER_IP = 4;
const WANT_OUT = 8;
const OLD_FRIENDS = 8;       // the longest-connected incoming peers keep their places
const HANDSHAKE_GRACE = 3000;
const TRIES = 5;             // an address that never answered is forgotten after this many tries
const MAX_GOSSIP = 8;        // PEERS messages taken from one connection (a node sends one)
const ROOM = 2 * 1048576;             // less than this waiting in the socket → room for more bulk data
export const MAX_QUEUE = 24 * 1048576; // more than this waiting → the peer does not read: dropped
const MAX_QUEUE_ALL = 128 * 1048576;   // all peers together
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
const plain = (s) => String(s).slice(0, 120).replace(/[^\x20-\x7e]/g, '?'); // a peer's text in our log
const v4of = (ip) => /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(ip ?? '')?.[1] ?? ip ?? '';
const local = (ip) => /^(127\.|::1$)/.test(v4of(ip));

// Addresses that are not on the public internet. 100.64.0.0/10 is what a proxy or a carrier NAT shows.
const INNER = new net.BlockList();
for (const [a, n] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24],
  ['192.0.2.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 3]]) INNER.addSubnet(a, n, 'ipv4');
export function isPublicIp(raw) {
  const ip = v4of(raw), v = net.isIP(ip);
  if (v === 4) return !INNER.check(ip, 'ipv4');
  return v === 6 && /^[23][0-9a-f]{3}:/i.test(ip) && !/^2002:/i.test(ip); // 2000::/3 without 6to4
}
// May an address heard from a peer be dialed: a public IP or an ordinary host name (127.1 or 2130706433 are not names).
const publicHost = (host) => (net.isIP(host) ? isPublicIp(host)
  : /^[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z][a-z0-9-]*$/i.test(host) && !/\.(local|localhost|localdomain|internal|intranet|lan|home|arpa|test|invalid|example)$/i.test(host));
// …and the name must not lead inside either.
const publicLookup = (host, opts, done) => lookup(host, opts, (err, addr, family) => {
  const list = Array.isArray(addr) ? addr.map((a) => a.address) : [addr];
  if (!err && !list.every(isPublicIp)) return done(Object.assign(new Error('not a public address'), { code: 'EPRIVATE' }));
  return done(err, addr, family);
});
// Who shares the limit of connections from one place: an IPv4 address, or an IPv6 /64 (one customer gets a whole /64).
// Addresses that are not public belong to a proxy in front of us: everyone comes from there, so there is no limit per address.
export function ipGroup(raw) {
  const ip = v4of(raw);
  if (!isPublicIp(ip)) return null;
  if (net.isIP(ip) === 4) return ip;
  const [left, right] = ip.toLowerCase().split('::');
  const a = left ? left.split(':') : [], b = right ? right.split(':') : [];
  return [...a, ...Array(Math.max(0, ip.includes('::') ? 8 - a.length - b.length : 0)).fill('0'), ...b].slice(0, 4).map((h) => h.replace(/^0+(?=.)/, '')).join(':') + '::/64';
}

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
    writeFileSync(file, JSON.stringify({ pkcs8: privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64') }), { mode: 0o600 });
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
    const start = bootstrap.map(parseAddr).filter(Boolean);
    // A network on one computer or inside one private network: its addresses are not public, and that is fine there.
    // A node that starts from a public address is on the internet, wherever it listens: private addresses that strangers
    // tell it are not dialed, and its own 127.0.0.1 is told to nobody.
    const own = parseAddr(announce)?.host ?? null;
    this.lan = (local(host) || (own !== null && net.isIP(own) !== 0 && !isPublicIp(own))) && !start.some((a) => publicHost(a.host));
    this.announce = announce ? parseAddr(announce)?.key ?? null : this.lan && host === '127.0.0.1' && port > 0 ? `127.0.0.1:${port}` : null;
    // The address book: address → { seed, ok: when it last worked (0 — never), fails, next: when to try again }.
    this.book = new Map();
    for (const a of start) if (a.key !== this.announce) this.book.set(a.key, { seed: true, ok: 0, fails: 0, next: 0 });
    this.bookFile = identityFile ? identityFile.replace(/\.p2p\.json$/, '') + '.peers.json' : null;
    this.#loadBook();
    this.at = new Map();      // address we dialed → id of the node that answered there
    this.self = new Set();    // addresses that turned out to be this node
    this.peers = new Map();   // id → peer
    this.links = new Set();   // all open connections, also those still in the handshake
    this.dialing = new Set();
    this.byIp = new Map();    // ipGroup → open connections
    this.online = true;
    this.trusted = () => false; // (validator key) → is it in the current set; the node fills it in
  }

  // Known addresses (for /status and tests).
  get known() { return [...this.book.keys()]; }

  // Bulk data for a peer goes out only while there is room; the event 'room' says when there is room again.
  room(peer) { return !peer.dropped && peer.sock.writableLength < ROOM; }

  start() {
    this.server = net.createServer((sock) => this.#attach(sock, null));
    this.server.on('error', (e) => this.emit('log', `TCP server: ${e.message}`));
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

  // → how many bytes went out (0: not sent).
  send(peer, msg) {
    if (peer.dropped || !peer.sock.writable) return 0;
    if (peer.sock.writableLength > MAX_QUEUE) { this.#drop(peer, 'does not read what is sent to it'); return 0; }
    if (!peer.tx) { const b = encode(msg); peer.sock.write(b); return b.length; }
    const body = Buffer.from(JSON.stringify(msg), 'utf8');
    if (body.length + 16 > MAX_FRAME) { this.emit('log', `not sent to ${peer.name}: a ${plain(msg.t)} message of ${body.length} bytes is too large`); return 0; }
    const iv = Buffer.alloc(12);
    iv.writeBigUInt64BE(peer.tx.n++, 4);
    const c = createCipheriv('aes-256-gcm', peer.tx.key, iv);
    const ct = Buffer.concat([c.update(body), c.final(), c.getAuthTag()]);
    const head = Buffer.alloc(4);
    head.writeUInt32BE(ct.length);
    peer.sock.write(Buffer.concat([head, ct]));
    return ct.length + 4;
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

  strike(peer, why) { // ten bad messages → disconnect
    if (++peer.strikes >= 10) this.#drop(peer, `too many bad messages (${plain(why)})`);
  }

  // ───────────── the address book ─────────────

  #loadBook() {
    if (!this.bookFile || !existsSync(this.bookFile)) return;
    try {
      const { ok } = JSON.parse(readFileSync(this.bookFile, 'utf8'));
      for (const [k, t] of Object.entries(ok ?? {}).slice(0, MAX_KNOWN / 2)) {
        const a = parseAddr(k);
        if (a && Number.isSafeInteger(t) && a.key !== this.announce && !this.book.has(a.key) && (this.lan || publicHost(a.host))) this.book.set(a.key, { seed: false, ok: t, fails: 0, next: 0 });
      }
    } catch { /* it fills up again by itself */ }
  }

  #saveBook() {
    if (!this.bookFile) return;
    const ok = [...this.book].filter(([, e]) => e.ok).sort((x, y) => y[1].ok - x[1].ok).slice(0, MAX_KNOWN / 2).map(([k, e]) => [k, e.ok]);
    try { writeFileSync(this.bookFile + '.tmp', JSON.stringify({ v: 1, ok: Object.fromEntries(ok) })); renameSync(this.bookFile + '.tmp', this.bookFile); } catch { /* only a help for the next start */ }
  }

  // An address a peer told us about (its own or somebody's). src: who told it.
  #learn(addr, src) {
    const a = parseAddr(addr);
    if (!a || a.key === this.announce || this.self.has(a.key) || this.book.has(a.key)) return;
    if (!this.lan && !publicHost(a.host)) return;
    if (!this.lan && this.known.filter((k) => parseAddr(k).host === a.host).length >= MAX_PER_HOST) return;
    if (this.book.size >= MAX_KNOWN) { // full: an address that never worked gives way, from whoever told the most; one that worked never does
      const weak = new Map();
      for (const [k, e] of this.book) if (!e.seed && !e.ok) weak.set(e.src, [...(weak.get(e.src) ?? []), k]);
      const most = [...weak.values()].sort((x, y) => y.length - x.length)[0];
      if (!most) return;
      this.book.delete(most[Math.floor(Math.random() * most.length)]);
    }
    this.book.set(a.key, { seed: false, ok: 0, fails: 0, next: 0, src });
  }

  #worked(key, id) {
    this.at.set(key, id);
    const e = this.book.get(key);
    if (!e) return;
    const first = !e.ok || Date.now() - e.ok > 3600_000;
    e.ok = Date.now(); e.fails = 0; e.next = 0;
    if (first) this.#saveBook();
  }

  #failed(key) {
    const e = this.book.get(key);
    if (!e) return;
    e.fails++;
    // A bootstrap node is tried every 2 s for a minute (it may be restarting), then every 30 s, and never forgotten.
    e.next = Date.now() + (e.seed ? (e.fails < 30 ? 0 : 30_000) : Math.min(10_000 * 2 ** e.fails, 3600_000));
    if (!e.seed && e.fails >= TRIES && Date.now() - e.ok > 7 * 86_400_000) this.book.delete(key);
  }

  // Is the node at this address already a peer (whoever opened the connection).
  #linked(key) {
    const id = this.at.get(key);
    return id !== undefined && this.peers.has(id);
  }

  // What we tell others: addresses that worked for us and those our peers announce for themselves.
  #tell() {
    const good = [...this.book].filter(([, e]) => e.ok).map(([k]) => k);
    const own = [...this.peers.values()].map((p) => parseAddr(p.hello?.addr)?.key).filter(Boolean);
    return [...new Set([...(this.announce ? [this.announce] : []), ...good, ...own])].filter((k) => this.lan || publicHost(parseAddr(k).host)).slice(0, 64);
  }

  // Every 2 s: bootstrap nodes — always; others — while outgoing is below WANT_OUT. Ping the existing ones.
  #maintain() {
    if (!this.online) return;
    const now = Date.now();
    const due = [...this.book].filter(([k, e]) => e.next <= now && !this.dialing.has(k) && !this.#linked(k));
    for (const [k, e] of due) if (e.seed) this.#dial(k);
    let budget = WANT_OUT - [...this.peers.values()].filter((p) => p.outbound).length - this.dialing.size;
    // Those that worked go first, the others in turn by who told them: a peer with 200 false addresses cannot stand in
    // front of a peer with one real address.
    const told = new Map();
    const rest = due.filter(([, e]) => !e.seed).sort(() => Math.random() - 0.5).map(([k, e]) => {
      if (e.ok) return { k, n: Math.random() };
      told.set(e.src, (told.get(e.src) ?? 0) + 1);
      return { k, n: told.get(e.src) + Math.random() };
    }).sort((x, y) => x.n - y.n);
    for (const { k } of rest) { if (budget-- <= 0) break; this.#dial(k); }
    for (const p of [...this.peers.values()]) {
      if (now - p.alive > 15_000) this.#drop(p, 'silent for over 15 s');
      else this.send(p, { t: 'PING' });
    }
    // All queues together: the longest goes first.
    const queues = [...this.links].map((p) => ({ p, n: p.sock.writableLength })).sort((x, y) => y.n - x.n);
    let all = queues.reduce((t, q) => t + q.n, 0);
    for (const q of queues) { if (all <= MAX_QUEUE_ALL) break; all -= q.n; this.#drop(q.p, 'too much unread data'); }
  }

  #dial(key) {
    const a = parseAddr(key);
    if (!a) { this.book.delete(key); return; }
    this.dialing.add(key);
    const open = this.lan || this.book.get(key)?.seed; // the operator's own choice may be anywhere
    const sock = net.connect({ port: a.port, host: a.host, ...(open ? {} : { lookup: publicLookup }) });
    let up = false;
    sock.setTimeout(8000, () => sock.destroy());
    sock.on('error', () => {});
    sock.once('close', () => { this.dialing.delete(key); if (!up) this.#failed(key); });
    sock.once('connect', () => { up = true; sock.setTimeout(0); this.dialing.delete(key); this.#attach(sock, key); });
  }

  // The incoming places are full. Free one: a connection stuck in its handshake, otherwise one of the peers that are
  // neither validators of the current set nor among the longest connected — from the place with the most connections.
  #makeRoom() {
    const ins = [...this.links].filter((p) => !p.outbound).sort((a, b) => a.born - b.born);
    const stuck = ins.find((p) => !p.authed && Date.now() - p.born > HANDSHAKE_GRACE);
    if (stuck) { this.#drop(stuck); return true; }
    const seats = new Map(); // validator key → places kept for it (2 at most: any number of nodes can show one key)
    const open = ins.filter((p) => p.authed).filter((p) => {
      if (!p.validator || !this.trusted(p.validator)) return true;
      const n = (seats.get(p.validator) ?? 0) + 1;
      seats.set(p.validator, n);
      return n > 2;
    }).slice(OLD_FRIENDS);
    if (!open.length) return false;
    const group = (p) => p.group ?? p.ip;
    const size = new Map();
    for (const p of open) size.set(group(p), (size.get(group(p)) ?? 0) + 1);
    const most = Math.max(...size.values());
    const from = open.filter((p) => size.get(group(p)) === most);
    this.#drop(from[Math.floor(Math.random() * from.length)], 'its place went to a new connection');
    return true;
  }

  #attach(sock, dialKey) {
    if (!this.online) return sock.destroy();
    const ip = sock.remoteAddress;
    const group = ipGroup(ip);
    if (!dialKey) {
      if (group && (this.byIp.get(group) ?? 0) >= MAX_PER_IP) return sock.destroy();
      if ([...this.links].filter((p) => !p.outbound).length >= MAX_IN && !this.#makeRoom()) return sock.destroy();
    } else if (this.links.size >= MAX_SOCKETS) return sock.destroy();
    if (group) {
      this.byIp.set(group, (this.byIp.get(group) ?? 0) + 1);
      sock.once('close', () => { const n = (this.byIp.get(group) ?? 1) - 1; if (n > 0) this.byIp.set(group, n); else this.byIp.delete(group); });
    }

    const x = generateKeyPairSync('x25519');
    const k = generateKeyPairSync('ml-kem-1024');
    const peer = {
      sock, ip, group, id: null, name: null, addr: dialKey, dialed: dialKey, port: null, outbound: dialKey !== null, born: Date.now(), alive: Date.now(), strikes: 0, dropped: false,
      eph: { x, k }, hello: null, myHello: null, ssOut: null, ssIn: null, tx: null, rx: null, authed: false,
    };
    this.links.add(peer);
    const reader = new FrameReader((m) => this.#onPlain(peer, m), (e) => this.#drop(peer, e.message), (buf) => this.#onSealed(peer, buf), () => Boolean(peer.rx), MAX_PLAIN);
    // Whatever goes wrong while a peer's message is handled costs that peer its connection, never the node. Two kinds of
    // errors still stop the node on purpose: a disk that does not take our journals, and a seal that broke off halfway
    // (xnode.finalize marks it) — going on with a half-written state would be worse than a restart.
    sock.on('data', (c) => {
      try { reader.push(c); } catch (e) {
        if (!e || e.fatal || e.syscall) throw e;
        this.emit('log', `error in a message from ${peer.name ?? ip}: ${plain(e.message)} ${plain(String(e.stack).split('\n')[1]?.trim() ?? '')}`);
        this.#drop(peer, 'a message this node could not handle');
      }
    });
    sock.on('drain', () => { if (peer.authed && !peer.dropped) this.emit('room', peer); });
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
      if (m.proto !== PROTO) return this.#drop(peer, `another protocol: ${plain(m.proto)}`);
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
      if (peerIdOf(peer.idPub) === this.id) { if (peer.dialed) { this.book.delete(peer.dialed); this.self.add(peer.dialed); } return this.#drop(peer); }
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
      m = parseJson(pt);
    } catch { return this.#drop(peer, 'frame does not decrypt or is not JSON'); }
    if (!m || typeof m.t !== 'string') return this.#drop(peer, 'message without a type');
    peer.alive = Date.now();
    peer.frame = buf.length; // size of the message being handled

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
      if (peer.dialed) this.#worked(peer.dialed, peer.id);
      const existing = this.peers.get(peer.id);
      if (existing) {
        const preferred = this.id < peer.id ? this.id : peer.id;
        const opener = (p) => (p.outbound ? this.id : p.id);
        if (opener(peer) === preferred && opener(existing) !== preferred) { existing.replaced = true; this.#drop(existing); }
        else { peer.duplicate = true; return this.#drop(peer); }
      }
      this.peers.set(peer.id, peer);
      if (peer.hello.addr) this.#learn(peer.hello.addr, peer.id);
      this.send(peer, { t: 'PEERS', addrs: this.#tell() });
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
        if (!Array.isArray(m.addrs) || (peer.gossip = (peer.gossip ?? 0) + 1) > MAX_GOSSIP) return this.strike(peer, 'bad PEERS');
        for (const a of m.addrs.slice(0, 64)) if (typeof a === 'string') this.#learn(a, peer.id);
        return;
      default:
        this.emit('msg', peer, m);
    }
  }

  #drop(peer, why) {
    if (peer.dropped) return;
    peer.dropped = true;
    this.links.delete(peer);
    clearTimeout(peer.timer);
    peer.sock.destroy();
    if (peer.dialed && !peer.authed) this.#failed(peer.dialed);
    if (peer.id && this.peers.get(peer.id) === peer) {
      this.peers.delete(peer.id);
      if (!peer.replaced) this.emit('peer:down', peer, why);
    } else if (why && !peer.duplicate) {
      this.emit('log', `connection refused: ${why}`);
    }
  }
}
