// xchain SDK · messenger relay (server side, Node ≥ 24). Run by a service of type III and up; its address goes on the
// chain with the rank op relay. Framework-free: three JSON calls, mount them on any HTTP server.
//
//   const relay = createRelay({ file: './relay.json', keysOf: (address) => fetch(node + '/msgkeys/' + address)… })
//   POST /put    { mailbox, box, i }        anyone; i = proof of work over putDigest(mailbox, box) — stops floods
//   POST /fetch  { auth, since }            only the mailbox owner (signed with the account key, checked on the chain)
//   POST /ack    { auth, ids }              the owner deletes what it has read
//
// The relay keeps: mailbox id → [{ id, at, box }]. It never learns the sender (the box is sealed) and never stores
// IP addresses or request logs. Boxes expire after ttlDays even if never read.

import { readFileSync, writeFileSync, renameSync, existsSync } from 'node:fs';
import * as C from './xcrypto.mjs';
import { putDigest, authDigest, mailboxOf } from './msg.mjs';

const MAX_BOX = 90_000;      // bytes of JSON (64 KB padded text + keys + base64)
const AUTH_SKEW = 5 * 60_000;

export function createRelay({ file = null, keysOf, workBits = 14, ttlDays = 30, maxPerMailbox = 500, maxMailboxes = 200_000, maxBytes = 256 * 1024 * 1024 } = {}) {
  if (typeof keysOf !== 'function') throw new Error('keysOf(address) is needed: it reads the messenger keys from the chain');
  const boxes = new Map(); // mailbox → [{ id, at, box, n: its size, d: its digest }]
  let bytes = 0;           // of all boxes together: the relay shares its memory with the site it runs in
  const keepList = (m, list) => {
    for (const b of boxes.get(m) ?? []) bytes -= b.n;
    for (const b of list) bytes += (b.n ??= JSON.stringify(b.box).length);
    if (list.length) boxes.set(m, list); else boxes.delete(m);
  };
  if (file && existsSync(file)) {
    try { for (const [m, list] of JSON.parse(readFileSync(file, 'utf8'))) keepList(m, list); } catch { /* a broken file starts empty */ }
  }
  let dirty = false;
  const save = () => {
    if (!file || !dirty) return;
    dirty = false;
    writeFileSync(file + '.tmp', JSON.stringify([...boxes]));
    renameSync(file + '.tmp', file);
  };
  const timer = setInterval(() => { expire(); save(); }, 10_000);
  timer.unref?.();
  const expire = () => {
    const old = Date.now() - ttlDays * 86_400_000;
    for (const [m, list] of boxes) {
      const keep = list.filter((b) => b.at > old);
      if (keep.length !== list.length) { dirty = true; keepList(m, keep); }
    }
  };
  const bad = (status, error) => ({ status, json: { error } });

  // The owner proves the mailbox is theirs: signature by the account whose published X25519 key gives this mailbox.
  async function owner(auth, what) {
    if (!auth || typeof auth !== 'object') return 'auth is needed';
    const { mailbox, address, pub, t, sig } = auth;
    if (!/^[0-9a-f]{32}$/.test(mailbox ?? '') || !C.isAddress(address) || typeof pub !== 'string' || typeof sig !== 'string' || !Number.isSafeInteger(t)) return 'bad auth';
    if (Math.abs(Date.now() - t) > AUTH_SKEW) return 'auth is too old (check the clock)';
    if (C.addressOf(pub) !== address) return 'bad auth';
    const keys = await keysOf(address);
    if (!keys?.x || mailboxOf(keys.x) !== mailbox) return 'this mailbox does not belong to this address (publish your messenger keys first)';
    if (!(await C.verifySig(pub, authDigest(mailbox, t, what), sig))) return 'bad signature';
    return null;
  }

  return {
    workBits,
    async handle(path, body) {
      try {
        if (path === '/put') {
          const { mailbox, box, i } = body ?? {};
          if (!/^[0-9a-f]{32}$/.test(mailbox ?? '') || !box || typeof box !== 'object') return bad(400, 'mailbox and box are needed');
          const n = JSON.stringify(box).length;
          if (n > MAX_BOX) return bad(413, 'the box is too large');
          if (!Number.isSafeInteger(i) || C.zeroBits(C.hash(putDigest(mailbox, box) + ':' + i)) < workBits) return bad(400, `proof of work: ${workBits} bits`);
          const list = boxes.get(mailbox) ?? [];
          if (!boxes.has(mailbox) && boxes.size >= maxMailboxes) return bad(503, 'the relay is full');
          // the same box again (a sender's retry, or one proof of work used many times) is kept once
          const d = putDigest(mailbox, box);
          const twin = list.find((b) => (b.d ??= putDigest(mailbox, b.box)) === d);
          if (twin) return { status: 200, json: { ok: true, id: twin.id } };
          if (list.length >= maxPerMailbox) return bad(507, 'this mailbox is full: the owner has not read it');
          if (bytes + n > maxBytes) return bad(503, 'the relay is full');
          const id = C.toHex(C.randomBytes(12));
          keepList(mailbox, [...list, { id, at: Date.now(), box, n, d }]);
          dirty = true;
          return { status: 200, json: { ok: true, id } };
        }
        if (path === '/fetch') {
          const why = await owner(body?.auth, 'fetch');
          if (why) return bad(403, why);
          const since = Number(body.since) || 0;
          return { status: 200, json: { items: (boxes.get(body.auth.mailbox) ?? []).filter((b) => b.at > since).map(({ id, at, box }) => ({ id, at, box })) } };
        }
        if (path === '/ack') {
          const why = await owner(body?.auth, 'ack');
          if (why) return bad(403, why);
          const ids = new Set(Array.isArray(body.ids) ? body.ids : []);
          const list = (boxes.get(body.auth.mailbox) ?? []).filter((b) => !ids.has(b.id));
          keepList(body.auth.mailbox, list);
          dirty = true;
          return { status: 200, json: { ok: true } };
        }
        if (path === '/info') return { status: 200, json: { relay: 'xchain-msg', v: 1, workBits, ttlDays, maxPerMailbox } };
        return bad(404, 'unknown');
      } catch (e) { return bad(500, 'relay error'); }
    },
    flush() { dirty = true; save(); },
    close() { clearInterval(timer); save(); },
    stats: () => ({ bytes, mailboxes: boxes.size, boxes: [...boxes.values()].reduce((n, l) => n + l.length, 0) }),
  };
}

// A ready mount for node:http (or Express: app.post('/msg/:op', express.json({ limit: '128kb' }), …)).
export function relayHandler(relay, prefix = '/msg') {
  // a connection cut off half way ends this request only, never the server it runs in
  return (req, res, next) => serve(req, res, next).catch(() => { res.destroy(); return true; });
  async function serve(req, res, next) {
    const path = req.url.split('?')[0];
    if (!path.startsWith(prefix + '/')) return next ? next() : false;
    const cors = { 'access-control-allow-origin': '*', 'access-control-allow-headers': 'content-type', 'access-control-allow-methods': 'GET, POST, OPTIONS' };
    if (req.method === 'OPTIONS') { res.writeHead(204, cors); res.end(); return true; }
    let body = req.body;
    if (body === undefined && req.method === 'POST') {
      const chunks = []; let n = 0;
      for await (const c of req) { n += c.length; if (n > 200_000) { res.writeHead(413).end(); return true; } chunks.push(c); }
      try { body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'); } catch { body = null; }
    }
    const r = await relay.handle(path.slice(prefix.length), req.method === 'GET' ? null : body);
    res.writeHead(r.status, { 'content-type': 'application/json', 'cache-control': 'no-store', ...cors });
    res.end(JSON.stringify(r.json));
    return true;
  }
}
