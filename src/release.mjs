// xchain · signed node releases (for automatic updates)
//
// A release is the node package plus a manifest signed with the RELEASE KEY (hybrid Ed25519 + ML-DSA-87, like every
// key in xchain). Its public half is pinned in src/release-pub.json, so a node installs only packages signed by that key:
// a compromised website can swap the file and its checksum, but it cannot forge the signature.
//
//   manifest { kind: 'xchain/release', v: 1, build, sha384, size, published, notes }   + sig: { u }
//   build      — whole number, grows with every release (seconds since 1970 when it was made)
//   sha384     — of xchain-node.tar.gz
//   published  — when it was signed; nodes install it only RELEASE_DELAY later (time to notice and withdraw a bad one)
import { readFileSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { hash, canon, isPub, verifySig } from './crypto.mjs';

export const RELEASE_DELAY = 24 * 3600_000;
const HERE = dirname(fileURLToPath(import.meta.url));

// The pinned public release key (null until the owner has made one with tools/release-key.mjs). This is the FIRST key:
// the one that signs today is found by following the key handovers from it (below).
function pinned() {
  const p = join(HERE, 'release-pub.json');
  if (!existsSync(p)) return {};
  try { return JSON.parse(readFileSync(p, 'utf8')) ?? {}; } catch { return {}; }
}
export function releasePub() { const { pub } = pinned(); return isPub(pub) ? pub : null; }
export function pinnedHandovers() { const { handovers } = pinned(); return Array.isArray(handovers) ? handovers : []; }

// ── key handovers ──
// The release key can be replaced without trusting anyone new: the old key and the new key both sign
//   { kind: 'xchain/key-handover', v: 1, from: <old pub>, to: <new pub>, at }      + u (by from) + w (by to)
// The new key's signature proves its owner holds it (no handover to a mistyped or unknown key). Handovers are pinned in
// src/release-pub.json and every signed manifest carries them too (field chain, outside the signature: each handover
// proves itself), so a node or wallet that only knows the first key still follows the chain to today's key.
// After a handover the old key signs nothing that counts. Two different handovers from one key mean that key was
// stolen: the chain stops there and no release is accepted until people look (a stolen key cannot win a race quietly).
const HANDOVER = ['at', 'from', 'kind', 'to', 'v'];
export const MAX_HANDOVERS = 16;
export const handoverBody = (h) => ({ kind: h.kind, v: h.v, from: h.from, to: h.to, at: h.at });
export const handoverZ = (h) => hash('xchain/key-handover/v1|' + canon(handoverBody(h)));
// → null when the handover is genuine, otherwise what is wrong
export function checkHandover(h) {
  if (!h || typeof h !== 'object' || Object.keys(h).filter((k) => k !== 'u' && k !== 'w').sort().join(',') !== HANDOVER.join(',')) return 'malformed key handover';
  if (h.kind !== 'xchain/key-handover' || h.v !== 1) return 'unknown key handover';
  if (!isPub(h.from) || !isPub(h.to) || h.from === h.to || !Number.isSafeInteger(h.at) || h.at < 1) return 'bad fields in the key handover';
  const z = handoverZ(h);
  if (typeof h.u !== 'string' || !verifySig(h.from, z, h.u)) return 'the old key did not sign this handover';
  if (typeof h.w !== 'string' || !verifySig(h.to, z, h.w)) return 'the new key did not sign this handover';
  return null;
}
// Both halves, when both keys are on one machine (tools/release-key-rotate.mjs).
export function signHandover(oldKp, newKp, at = Date.now()) {
  const h = { kind: 'xchain/key-handover', v: 1, from: oldKp.pub, to: newKp.pub, at };
  const z = handoverZ(h);
  return { ...h, u: oldKp.sign(z), w: newKp.sign(z) };
}
// Follow the handovers from `first` → { pub } (today's key) or { why } (a conflict, or no key).
export function currentKey(first = releasePub(), handovers = pinnedHandovers()) {
  if (!isPub(first)) return { why: 'no release key is pinned in this node' };
  const next = new Map(); // from → to (genuine handovers only)
  for (const h of Array.isArray(handovers) ? handovers.slice(0, 4 * MAX_HANDOVERS) : []) {
    if (checkHandover(h)) continue;
    const had = next.get(h.from);
    if (had && had !== h.to) return { why: 'two different handovers from one release key: it may be stolen, so no release is accepted' };
    next.set(h.from, h.to);
  }
  let pub = first;
  const seen = new Set([pub]);
  for (let i = 0; i < MAX_HANDOVERS && next.has(pub); i++) {
    pub = next.get(pub);
    if (seen.has(pub)) return { why: 'the key handovers go round in a circle' };
    seen.add(pub);
  }
  return { pub };
}
// The handovers that lead from `first` to today's key, in order (what a manifest carries in chain).
export function chainFrom(first = releasePub(), handovers = pinnedHandovers()) {
  const out = [];
  let pub = first;
  for (let i = 0; i < MAX_HANDOVERS; i++) {
    const h = handovers.find((x) => x.from === pub && !checkHandover(x));
    if (!h) break;
    out.push(h);
    pub = h.to;
  }
  return out;
}

const BODY = ['build', 'kind', 'notes', 'published', 'sha384', 'size', 'v'];
export const manifestBody = (m) => ({ kind: m.kind, v: m.v, build: m.build, sha384: m.sha384, size: m.size, published: m.published, notes: m.notes });
export const manifestZ = (m) => hash('xchain/release/v1|' + canon(manifestBody(m)));

// chain: the key handovers from the first key to kp (pinned ones by default); they go with the manifest unsigned.
export function signManifest(kp, body, chain = chainFrom()) {
  const m = { kind: 'xchain/release', v: 1, ...body }; // body.kind 'xchain/cli-release' signs a console wallet copy
  const out = { ...manifestBody(m), u: kp.sign(manifestZ(m)) };
  if (chain.length) out.chain = chain;
  return out;
}

// → null when the manifest is genuine, otherwise what is wrong.
// first: the key this node starts from (the pinned first key; tests pass their own). The manifest must be signed by
// today's key: the one the handovers lead to (pinned ones and those the manifest carries).
export function checkManifest(m, first = releasePub(), kind = 'xchain/release', handovers = pinnedHandovers()) {
  if (!first) return 'no release key is pinned in this node';
  if (!m || typeof m !== 'object' || Object.keys(m).filter((k) => k !== 'u' && k !== 'chain').sort().join(',') !== BODY.join(',')) return 'malformed release manifest';
  if (m.chain !== undefined && (!Array.isArray(m.chain) || m.chain.length > MAX_HANDOVERS)) return 'malformed key handovers in the manifest';
  const key = currentKey(first, [...handovers, ...(m.chain ?? [])]);
  if (key.why) return key.why;
  const pub = key.pub;
  if (m.kind !== kind || m.v !== 1) return 'unknown release manifest';
  if (!Number.isSafeInteger(m.build) || m.build < 1 || !Number.isSafeInteger(m.size) || m.size < 1 || !Number.isSafeInteger(m.published)) return 'bad numbers in the manifest';
  if (typeof m.sha384 !== 'string' || !/^[0-9a-f]{96}$/.test(m.sha384) || typeof m.notes !== 'string' || m.notes.length > 500) return 'bad fields in the manifest';
  if (typeof m.u !== 'string' || !verifySig(pub, manifestZ(m), m.u)) return 'the release signature is not valid';
  return null;
}

// The build this code was packed as (0 when run from a source checkout).
export function currentBuild(root) {
  try { const b = Number(JSON.parse(readFileSync(join(root, 'build.json'), 'utf8')).build); return Number.isSafeInteger(b) && b > 0 ? b : 0; } catch { return 0; }
}
