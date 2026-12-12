// xchain · node storage (append-only journals)
//
// Before, the whole node state was rewritten into one JSON file. With post-quantum signatures a seal weighs ~60 KB,
// so the file grew by hundreds of megabytes and within days went past V8's string limit. Now:
//
//   nodeK.seals.jsonl  — one line per seal { seal, votes } (append only)
//   nodeK.pool.jsonl   — one line per object  { o, s }  (s — when the node first saw it)
//   nodeK.snap.json    — checkpoint: the whole final state at height h (src/snapshot.mjs)
//   nodeK.seals.idx.jsonl — index of the seals below the checkpoint (see extendIndex): a start reads it instead of the journal
//
// Seal journal compression (November 2026). A main-network seal is 65 KB, 26 KB of it the same
// validator public keys (author, reward, every vote), and signatures written as hex (twice as long as bytes).
// Now a seal line is { c: 2, e: compressed entry }:
//   • a validator key is written into the journal once as a line { K: key }, after that — «~k<number>»
//   • long hex (signatures) — «~b<base64>» (a third shorter)
//   • a string that itself starts with «~» gets one more «~» in front (nothing gets mixed up)
// This is only the on-disk format: on the network, in signatures and in hashes the data is the same as before.
//
// The node keeps the votes of old seals on disk and reads them when needed (sealAt); in memory — only the latest.
// A non-archive node (keepVotes) drops the votes of old seals entirely (compact) — it keeps the epoch-change seals.
// No third-party libraries.

import { openSync, readSync, writeSync, closeSync, existsSync, mkdirSync, statSync, fsyncSync, renameSync, rmSync, truncateSync } from 'node:fs';
import { dirname } from 'node:path';
import { isPub } from './crypto.mjs';

const CHUNK = 4 << 20;
const LONG_HEX = /^(?:[0-9a-f]{2}){256,}$/; // from 256 bytes — signatures

// Where the last complete line ends (just after its "\n"); 0 if there is none.
function lastLineEnd(fd, size) {
  const step = 64 * 1024;
  const buf = Buffer.alloc(step);
  for (let end = size; end > 0; end -= step) {
    const start = Math.max(0, end - step);
    const n = readSync(fd, buf, 0, end - start, start);
    for (let i = n - 1; i >= 0; i--) if (buf[i] === 10) return start + i + 1;
  }
  return 0;
}

export class Store {
  constructor(file) {
    const base = file.replace(/\.json$/, '');
    this.legacy = file;
    this.sealsPath = base + '.seals.jsonl';
    this.poolPath = base + '.pool.jsonl';
    this.snapPath = base + '.snap.json';
    this.idxPath = base + '.seals.idx.jsonl';
    this.idxSeals = null;    // how many seals the index file holds (null — unknown: it is written from scratch)
    this.idxKeys = 0;        // how many keys of the table it holds
    mkdirSync(dirname(file), { recursive: true });
    this.fds = {};
    this.sizes = {};
    this.tab = { keys: [], idx: new Map() }; // the journal's key table: number ↔ key (lines { K })
    this.plain = 0;          // how many seal lines are still in the old (uncompressed) form
  }

  hasLog() { return existsSync(this.sealsPath) || existsSync(this.poolPath); }

  #fd(path) {
    if (this.fds[path] === undefined) {
      let size = existsSync(path) ? statSync(path).size : 0;
      // Audit 2026-12: a write cut off by a crash or a power cut leaves a last line without "\n". The loader skips it,
      // but the next append glued onto it, and that made a damaged line in the MIDDLE of the journal: every later start
      // stopped loading there. The unfinished tail is cut off before the first append.
      if (size > 0) {
        const rd = openSync(path, 'r');
        let keep;
        try { keep = lastLineEnd(rd, size); } finally { closeSync(rd); }
        if (keep !== size) { truncateSync(path, keep); size = keep; }
      }
      this.fds[path] = openSync(path, 'a+');
      this.sizes[path] = size;
    }
    return this.fds[path];
  }

  #appendText(path, text) {
    const fd = this.#fd(path);
    const buf = Buffer.from(text + '\n', 'utf8');
    const off = this.sizes[path];
    writeSync(fd, buf, 0, buf.length, null);
    this.sizes[path] += buf.length;
    return { off, len: buf.length - 1 };
  }

  appendPool(o, seen) { this.#appendText(this.poolPath, JSON.stringify({ o, s: seen ?? null })); }

  // ── seal entry compression ──
  #pack(v, newKeys, tab) {
    if (typeof v === 'string') {
      if (isPub(v)) {
        let i = tab.idx.get(v);
        if (i === undefined) { i = tab.keys.length; tab.keys.push(v); tab.idx.set(v, i); newKeys.push(v); }
        return '~k' + i;
      }
      if (v.length >= 512 && LONG_HEX.test(v)) return '~b' + Buffer.from(v, 'hex').toString('base64');
      return v.startsWith('~') ? '~' + v : v;
    }
    if (Array.isArray(v)) return v.map((x) => this.#pack(x, newKeys, tab));
    if (v && typeof v === 'object') { const o = {}; for (const [k, x] of Object.entries(v)) o[k] = this.#pack(x, newKeys, tab); return o; }
    return v;
  }

  #unpack(v) {
    if (typeof v === 'string') {
      if (!v.startsWith('~')) return v;
      if (v.startsWith('~~')) return v.slice(1);
      if (v.startsWith('~k')) { const k = this.tab.keys[Number(v.slice(2))]; if (k === undefined) throw new Error('key missing from the journal table'); return k; }
      if (v.startsWith('~b')) return Buffer.from(v.slice(2), 'base64').toString('hex');
      throw new Error('unknown entry in the journal');
    }
    if (Array.isArray(v)) return v.map((x) => this.#unpack(x));
    if (v && typeof v === 'object') { const o = {}; for (const [k, x] of Object.entries(v)) o[k] = this.#unpack(x); return o; }
    return v;
  }

  // Line text for a seal entry (and the lines of new keys before it).
  #sealLines(entry, tab = this.tab) {
    const newKeys = [];
    const e = this.#pack(entry, newKeys, tab);
    return { keys: newKeys.map((k) => JSON.stringify({ K: k })), line: JSON.stringify({ c: 2, e }) };
  }

  // A seal goes to disk at once (fsync): after «final» it must never be lost.
  appendSeal(entry) {
    const { keys, line } = this.#sealLines(entry);
    for (const k of keys) this.#appendText(this.sealsPath, k);
    const pos = this.#appendText(this.sealsPath, line);
    try { fsyncSync(this.fds[this.sealsPath]); } catch { /* not every FS supports this */ }
    return pos;
  }

  #decode(text) {
    const r = JSON.parse(text);
    if (r && r.c === 2) return this.#unpack(r.e);
    return r;
  }

  sealAt(pos) {
    const fd = this.#fd(this.sealsPath);
    const buf = Buffer.alloc(pos.len);
    readSync(fd, buf, 0, pos.len, pos.off);
    return this.#decode(buf.toString('utf8'));
  }

  // ── index of old seals (December 2026) ──
  // A start used to read and parse the whole journal (1 GB, 65 KB a seal, almost all of it votes) twice, though from the
  // seals below the checkpoint it only needs their content. The network stands still while node1 starts, and the file
  // stays in the system's cache. The index holds those seals without votes and signatures, with their place in the journal.
  // It is never trusted: every seal must match its own hash and continue the one before it, the last must be the
  // checkpoint's seal, and the journal must hold that seal in that place. Anything wrong → the index is deleted and the
  // journal is read in full, as before. Lines: { v }, { K: key } (the same numbers as in the journal), { o, l, s: seal }.
  dropIndex() {
    if (this.fds[this.idxPath] !== undefined) { try { closeSync(this.fds[this.idxPath]); } catch { /* */ } delete this.fds[this.idxPath]; }
    rmSync(this.idxPath, { force: true });
    this.idxSeals = null; this.idxKeys = 0;
  }

  // Bring the index up to the first n seals. sealOf(i) — the seal, posOf(i) — its place in the journal.
  extendIndex(n, sealOf, posOf) {
    if (this.plain > 0 || !(n > 0)) return; // uncompressed lines: the journal is about to be rewritten
    if (this.idxSeals === null || this.idxSeals > n) { this.dropIndex(); this.idxSeals = 0; this.#appendText(this.idxPath, JSON.stringify({ v: 1 })); }
    if (this.idxSeals === n) return;
    let out = this.tab.keys.slice(this.idxKeys).map((K) => JSON.stringify({ K }));
    const keys = this.tab.keys.length;
    // the journal's table, read only: the index must never add a key to it
    const table = { keys: [], idx: { get: (k) => this.tab.idx.get(k), set() { throw new Error('a key that is not in the journal'); } } };
    for (let i = this.idxSeals; i < n; i++) {
      const { u, ...s } = sealOf(i);
      const pos = posOf(i);
      if (!pos) throw new Error(`seal #${i + 1} has no place in the journal`);
      out.push(JSON.stringify({ o: pos.off, l: pos.len, s: this.#pack(s, [], table) }));
      if (out.length >= 2000) { this.#appendText(this.idxPath, out.join('\n')); out = []; }
    }
    if (out.length) this.#appendText(this.idxPath, out.join('\n'));
    try { fsyncSync(this.fds[this.idxPath]); } catch { /* not every FS supports this */ }
    this.idxSeals = n; this.idxKeys = keys;
  }

  // The first h seals from the index: { list: [{ entry, off, len }], end: where the journal goes on } or null.
  // key — the checkpoint's seal, net — what seal 1 continues, keyOf(seal), bodyOk(seal) — from src/seal.mjs.
  readIndex(h, { net, key, keyOf, bodyOk }) {
    if (!existsSync(this.idxPath)) return null;
    const was = this.tab;
    this.tab = { keys: [], idx: new Map() };
    const list = [];
    let prev = net, cut = null;
    try {
      let head = false;
      for (const { text, off, len } of this.lines(this.idxPath)) {
        const r = JSON.parse(text);
        if (!head) { if (r.v !== 1) throw new Error('unknown index'); head = true; continue; }
        if (typeof r.K === 'string') { this.tab.idx.set(r.K, this.tab.keys.length); this.tab.keys.push(r.K); continue; }
        const s = this.#unpack(r.s);
        if (s.h !== list.length + 1 || s.prev !== prev || !Number.isSafeInteger(r.o) || !Number.isSafeInteger(r.l) || !bodyOk(s)) throw new Error(`seal #${list.length + 1} of the index is damaged`);
        prev = keyOf(s);
        list.push({ entry: { seal: s, votes: null }, off: r.o, len: r.l });
        if (list.length === h) { cut = off + len + 1; break; }
      }
      if (list.length !== h || prev !== key) throw new Error('the index does not reach the checkpoint');
      const last = list[h - 1];
      if (keyOf(this.sealAt(last).seal) !== key) throw new Error('the journal holds another seal there');
      if (statSync(this.idxPath).size > cut) truncateSync(this.idxPath, cut); // seals after the checkpoint: added again later
      this.plain = 0; this.idxSeals = h; this.idxKeys = this.tab.keys.length;
      return { list, end: last.off + last.len + 1 };
    } catch (e) {
      this.tab = was;
      this.dropIndex();
      return { error: e.message };
    }
  }

  // Journal lines one by one (the file is read in chunks, not whole): { text, off, len }. from — the byte to start at.
  *lines(path, from = 0) {
    if (!existsSync(path)) return;
    const fd = openSync(path, 'r');
    try {
      let carry = Buffer.alloc(0), pos = from, base = from;
      const chunk = Buffer.alloc(CHUNK);
      for (;;) {
        const n = readSync(fd, chunk, 0, CHUNK, pos);
        if (n === 0) break;
        pos += n;
        let buf = Buffer.concat([carry, chunk.subarray(0, n)]);
        let start = 0;
        for (let i = 0; i < buf.length; i++) {
          if (buf[i] !== 10) continue;
          if (i > start) yield { text: buf.toString('utf8', start, i), off: base + start, len: i - start };
          start = i + 1;
        }
        base += start;
        carry = Buffer.from(buf.subarray(start));
      }
      // incomplete last line (an interrupted write) — skip it
    } finally { closeSync(fd); }
  }

  // Seals from the journal one by one: { entry, off, len } or { error }. Key lines fill the table.
  // from — where to go on after readIndex (the key table is already filled up to there).
  *seals(from = 0) {
    if (!from) { this.tab = { keys: [], idx: new Map() }; this.plain = 0; }
    let k = 0;
    for (const { text, off, len } of this.lines(this.sealsPath, from)) {
      k++;
      let r;
      try { r = JSON.parse(text); } catch { yield { error: `line ${k} of the seal journal is damaged` }; return; }
      if (r && typeof r.K === 'string') { this.tab.idx.set(r.K, this.tab.keys.length); this.tab.keys.push(r.K); continue; }
      let entry;
      try { entry = r?.c === 2 ? this.#unpack(r.e) : r; } catch (e) { yield { error: `line ${k}: ${e.message}` }; return; }
      if (r?.c !== 2) this.plain++;
      yield { entry, off, len };
    }
  }

  countLines(path) { let n = 0; for (const _ of this.lines(path)) n++; return n; }

  // Rewrite the seal journal: compress everything and (for a non-archive node) drop votes that keep(i, seal) does not ask for.
  // entries(i) gives seal entry i (with votes from disk). We write to a temporary file and swap it in with one rename.
  // Returns the new line positions.
  compact(n, entryAt, keep) {
    const tmp = this.sealsPath + '.tmp';
    rmSync(tmp, { force: true });
    const tab = { keys: [], idx: new Map() }; // a new table for the new file; the old one is read with the old table
    const fd = openSync(tmp, 'w');
    const pos = [];
    let size = 0;
    const write = (text) => { const b = Buffer.from(text + '\n', 'utf8'); writeSync(fd, b, 0, b.length, null); const p = { off: size, len: b.length - 1 }; size += b.length; return p; };
    try {
      for (let i = 0; i < n; i++) {
        const e = entryAt(i);
        const entry = keep(i, e.seal) ? e : { seal: e.seal, votes: null };
        const { keys: nk, line } = this.#sealLines(entry, tab);
        for (const k of nk) write(k);
        pos.push(write(line));
      }
      fsyncSync(fd);
    } catch (e) {
      closeSync(fd); rmSync(tmp, { force: true });
      throw e;
    }
    closeSync(fd);
    if (this.fds[this.sealsPath] !== undefined) { try { closeSync(this.fds[this.sealsPath]); } catch { /* */ } delete this.fds[this.sealsPath]; }
    this.dropIndex(); // every place in the journal changes (before the rename: a crash in between only costs a full read)
    renameSync(tmp, this.sealsPath);
    this.tab = tab;
    this.plain = 0;
    return pos;
  }

  close() { for (const fd of Object.values(this.fds)) { try { closeSync(fd); } catch { /* already closed */ } } this.fds = {}; }
}
