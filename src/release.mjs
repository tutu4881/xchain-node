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

// The pinned public release key (null until the owner has made one with tools/release-key.mjs).
export function releasePub() {
  const p = join(HERE, 'release-pub.json');
  if (!existsSync(p)) return null;
  try { const { pub } = JSON.parse(readFileSync(p, 'utf8')); return isPub(pub) ? pub : null; } catch { return null; }
}

const BODY = ['build', 'kind', 'notes', 'published', 'sha384', 'size', 'v'];
export const manifestBody = (m) => ({ kind: m.kind, v: m.v, build: m.build, sha384: m.sha384, size: m.size, published: m.published, notes: m.notes });
export const manifestZ = (m) => hash('xchain/release/v1|' + canon(manifestBody(m)));

export function signManifest(kp, body) {
  const m = { kind: 'xchain/release', v: 1, ...body }; // body.kind 'xchain/cli-release' signs a console wallet copy
  return { ...manifestBody(m), u: kp.sign(manifestZ(m)) };
}

// → null when the manifest is genuine, otherwise what is wrong
export function checkManifest(m, pub = releasePub(), kind = 'xchain/release') {
  if (!pub) return 'no release key is pinned in this node';
  if (!m || typeof m !== 'object' || Object.keys(m).filter((k) => k !== 'u').sort().join(',') !== BODY.join(',')) return 'malformed release manifest';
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
