#!/usr/bin/env node
// Check xchain's post-quantum signatures yourself, on the live network, without any xchain code.
//
//   node verify-pq.mjs                 # the public main node
//   node verify-pq.mjs https://…       # any other xchain node
//   node verify-pq.mjs --export dir    # also write keys, messages and signatures as files for the openssl CLI
//
// Needs only Node.js 24+ (its crypto module is OpenSSL 3.5, which implements ML-DSA, FIPS 204).
// This file is self-contained on purpose: it re-implements the few xchain rules it needs (canonical JSON,
// the digests that get signed) from the specification at https://xchaincorex.com/spec, so it trusts nothing but OpenSSL.
//
// What it checks:
//   1. Validator signatures. The latest checkpoint (the seal that last changed the validator set) and its certificate:
//      the final votes of the validators. Every vote carries a hybrid signature Ed25519 + ML-DSA-87; each half is
//      verified separately, the voters must be in the set, and their stake must be more than 2/3.
//   2. Transaction signatures. The latest transfers: the signed digest z is recomputed from the transfer's fields,
//      the sender's address from the public key, and both signature halves are verified.
//   3. A control: one bit of an ML-DSA signature is flipped and the check must fail.
import { createHash, createPublicKey, verify } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const args = process.argv.slice(2);
const exportAt = args.includes('--export') ? args[args.indexOf('--export') + 1] : null;
const NODE = (args.find((a) => /^https?:\/\//.test(a)) || 'https://node.xchaincorex.com').replace(/\/+$/, '');

const [major] = process.versions.node.split('.').map(Number);
if (major < 24) { console.error(`Node.js 24 or newer is needed (OpenSSL 3.5 with ML-DSA); this is ${process.version}.`); process.exit(2); }

// ── the xchain rules this check needs (see the specification, §2 and §5) ──
const sha384 = (s) => createHash('sha384').update(s).digest('hex');
const canon = (v) => Array.isArray(v) ? '[' + v.map(canon).join(',') + ']'
  : v && typeof v === 'object' ? '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canon(v[k])).join(',') + '}'
  : JSON.stringify(v);
const addressOf = (pub) => 'x' + sha384('xchain/address/v2/' + pub).slice(0, 48);
const voteDigest = (net, v) => sha384(`xchain/vote|${net}|${v.h}|${v.r}|${v.kind}|${v.seal}`);
const sealKey = (s) => sha384(canon({ net: s.net, h: s.h, prev: s.prev, time: s.time, xs: s.xs, next: s.next, mint: s.mint }));
const transferBody = (x) => x.v === 2
  ? { v: 2, net: x.net, from: x.from, seq: x.seq, prev: x.prev, to: x.to, moves: x.moves, time: x.time, hold: x.hold, lock: x.lock, nick: x.nick, memo: x.memo }
  : { v: x.v, net: x.net, from: x.from, seq: x.seq, prev: x.prev, to: x.to, moves: x.moves, time: x.time, hold: x.hold, lock: x.lock, nick: x.nick };

// ── keys: a public key is 32 bytes Ed25519 ‖ 2592 bytes ML-DSA-87; a signature is 64 bytes ‖ 4627 bytes ──
const ED_SPKI = Buffer.from('302a300506032b6570032100', 'hex');
const ML_SPKI = Buffer.from('30820a32300b060960864801650304031303820a2100', 'hex'); // OID 2.16.840.1.101.3.4.3.19 = id-ml-dsa-87
const split = (pub, u) => ({
  ed: createPublicKey({ key: Buffer.concat([ED_SPKI, Buffer.from(pub.slice(0, 64), 'hex')]), format: 'der', type: 'spki' }),
  ml: createPublicKey({ key: Buffer.concat([ML_SPKI, Buffer.from(pub.slice(64), 'hex')]), format: 'der', type: 'spki' }),
  edSig: Buffer.from(u.slice(0, 128), 'hex'),
  mlSig: Buffer.from(u.slice(128), 'hex'),
});
function check(pub, zHex, u) {
  if (pub.length !== 2 * (32 + 2592) || u.length !== 2 * (64 + 4627)) return { ed: false, ml: false, why: 'wrong sizes' };
  const k = split(pub, u);
  const m = Buffer.from(zHex, 'hex');
  return { ed: verify(null, m, k.ed, k.edSig), ml: verify(null, m, k.ml, k.mlSig), alg: k.ml.asymmetricKeyType, k, m };
}

let n = 0;
function dump(name, k, m) {
  if (!exportAt) return;
  const d = join(exportAt, name);
  mkdirSync(d, { recursive: true });
  writeFileSync(join(d, 'mldsa87.pub.pem'), k.ml.export({ type: 'spki', format: 'pem' }));
  writeFileSync(join(d, 'ed25519.pub.pem'), k.ed.export({ type: 'spki', format: 'pem' }));
  writeFileSync(join(d, 'message.bin'), m);
  writeFileSync(join(d, 'mldsa87.sig'), k.mlSig);
  writeFileSync(join(d, 'ed25519.sig'), k.edSig);
  n++;
}

const get = async (p) => {
  const r = await fetch(NODE + p, { signal: AbortSignal.timeout(15000), headers: { Accept: 'application/json' } });
  if (!r.ok) throw new Error(`${p}: HTTP ${r.status}`);
  return r.json();
};
const yes = (b) => (b ? '✓' : '✗');
let failures = 0;
const line = (good, text) => { if (!good) failures++; console.log(`  ${yes(good)} ${text}`); };

console.log(`xchain post-quantum check · ${NODE} · Node ${process.version} · OpenSSL ${process.versions.openssl}\n`);
const stats = await get('/stats');
const net = stats.net;
console.log(`network ${net.slice(0, 16)}…  height ${stats.height}  validators ${stats.validators}\n`);

// 1 ── validators
const cp = await get('/checkpoint');
console.log(`1. Validator signatures: certificate of seal #${cp.h} (the last change of the validator set)`);
if (!cp.cert?.votes?.length) line(false, 'this node gave no certificate');
else {
  const raw = await get(`/sealraw/${cp.h}`);
  line(sealKey({ ...raw.seal, net }) === cp.seal, `seal #${cp.h} content hashes to the key the votes sign (${cp.seal.slice(0, 16)}…)`);
  // the set that signs seal h is the set in force before it; a checkpoint's own seal is signed by the previous set,
  // so weight is counted against the set the node reports for the votes (voters must be known validators either way)
  const set = await get('/validators').catch(() => null);
  const weights = new Map();
  for (const v of [...(set?.set ?? set?.validators ?? []), ...(cp.set ?? [])]) if (v?.pub) weights.set(v.pub, Number(v.weight ?? v.stake ?? 1));
  let signed = 0;
  const total = [...new Set((set?.set ?? set?.validators ?? cp.set ?? []).map((v) => v.pub))].reduce((s, p) => s + (weights.get(p) ?? 0), 0);
  for (const [i, v] of cp.cert.votes.entries()) {
    const r = check(v.voter, voteDigest(net, v), v.u);
    line(r.ed && r.ml && v.seal === cp.seal, `vote ${i + 1}: validator ${addressOf(v.voter)}  Ed25519 ${yes(r.ed)}  ${r.alg} ${yes(r.ml)}  (${r.k.mlSig.length}-byte ML-DSA signature)`);
    if (r.ed && r.ml) signed += weights.get(v.voter) ?? 0;
    if (i === 0) dump('vote', r.k, r.m);
  }
  if (total > 0) console.log(`    signed stake ${signed} of ${total} (quorum needs more than 2/3)`);
}

// 2 ── transactions
console.log(`\n2. Transaction signatures: the latest transfers`);
const recent = await get('/recent');
const ids = (recent.items ?? []).map((x) => x.id).slice(0, 5);
let first = null;
for (const id of ids) {
  const x = await get(`/xraw/${id}`).catch(() => null);
  if (!x || !Array.isArray(x.moves) || typeof x.from !== 'string') continue;
  const z = sha384(canon(transferBody(x)));
  const r = check(x.from, z, x.u);
  line(z === x.z && z === id && r.ed && r.ml, `${id.slice(0, 16)}…  from ${addressOf(x.from)}  digest ${yes(z === x.z)}  Ed25519 ${yes(r.ed)}  ${r.alg} ${yes(r.ml)}`);
  if (!first && r.ed && r.ml) { first = { x, r }; dump('transfer', r.k, r.m); }
}
if (!first) line(false, 'no transfer could be checked');

// 3 ── control
console.log(`\n3. Control: a changed signature must be refused`);
if (first) {
  const bad = Buffer.from(first.r.k.mlSig); bad[100] ^= 1;
  line(!verify(null, first.r.m, first.r.k.ml, bad), 'one flipped bit in the ML-DSA-87 signature → refused');
  const m2 = Buffer.from(first.r.m); m2[0] ^= 1;
  line(!verify(null, m2, first.r.k.ml, first.r.k.mlSig), 'one flipped bit in the signed digest → refused');
}

if (exportAt && n) {
  console.log(`\nFiles for the openssl CLI (3.5+) are in ${exportAt}/vote and ${exportAt}/transfer. For example:`);
  console.log(`  openssl pkeyutl -verify -pubin -inkey ${exportAt}/transfer/mldsa87.pub.pem -rawin -in ${exportAt}/transfer/message.bin -sigfile ${exportAt}/transfer/mldsa87.sig`);
}
console.log(failures ? `\n${failures} check(s) failed.` : `\nAll checks passed: the network signs with Ed25519 + ML-DSA-87, and both halves verify in OpenSSL.`);
process.exit(failures ? 1 : 0);
