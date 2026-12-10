// xchain · fuzzing: thousands of broken objects and seals — the node must answer «no», not crash.
//   node test/fuzz.test.mjs [count, default 3000]
// We take real objects (X, ranks, deals, seals, votes, evidence) and break them at random:
// change field types, cut and extend strings, put in huge numbers, NaN, arrays, nested objects,
// remove and add keys. The checks (checkX, checkSeal, …) must throw only XError — their own, clear error.
// The node (in memory, no network) must return a status from receive(), not throw; the state does not change.
// The random seed is fixed (XCHAIN_FUZZ_SEED) — an error can be reproduced.
import { Keypair } from '../src/crypto.mjs';
import { makeGenesis, checkX, XError } from '../src/x.mjs';
import { buildX } from '../src/lattice.mjs';
import { makeRankOp, checkRankOp } from '../src/ranks.mjs';
import { makeEscrowOp, checkEscrowOp } from '../src/escrow.mjs';
import { makeTokenOp, checkTokenOp } from '../src/tokens.mjs';
import { makeRandOp, checkRandOp } from '../src/rand.mjs';
import { hash } from '../src/crypto.mjs';
import { makeSeal, makeVote, checkSeal, checkVote, sealKey } from '../src/seal.mjs';
import { makeProposalEvidence, checkEvidence } from '../src/evidence.mjs';
import { encode, decode } from '../src/snapshot.mjs';
import { XNode } from '../src/xnode.mjs';

const N = Number(process.argv[2]) || 3000;
let seed = Number(process.env.XCHAIN_FUZZ_SEED) || 20261128;
const rnd = () => { seed ^= seed << 13; seed ^= seed >>> 17; seed ^= seed << 5; return ((seed >>> 0) % 1_000_000) / 1_000_000; };
const pick = (a) => a[Math.floor(rnd() * a.length)];
const kp = (n) => new Keypair(n, Buffer.alloc(32, n.charCodeAt(0) + n.length));
const WORK = 4;

const owner = kp('owner'), val = kp('val'), bob = kp('bob');
const genesis = makeGenesis({ to: owner.address, ranges: [[1, 1_000_000]], time: Date.now() - 60_000 });
const config = { genesis, validators: [{ name: 'val', pub: val.pub }], work: WORK, rules: { dev: true }, imperator: owner.address };
const NET = genesis.z;

// Real samples
const x1 = buildX(owner, { net: NET, work: WORK, head: { seq: 0, id: null }, unspent: [{ parent: genesis.z, ranges: [[1, 1_000_000]] }] }, bob.address, [[1, 500]]);
const rank = makeRankOp(bob, { net: NET, op: 'apply', a: { name: 'Disk', url: 'https://disk.example', about: '' } }, WORK);
const esc = makeEscrowOp(owner, { net: NET, op: 'open', a: { to: bob.address, arbiter: null, amount: 10, until: Date.now() + 86_400_000, memo: 'x', quiet: null } }, WORK);
const xm = buildX(owner, { net: NET, work: WORK, head: { seq: 0, id: null }, unspent: [{ parent: genesis.z, ranges: [[1, 1_000_000]] }] }, bob.address, [[1, 7]], { memo: 'order 1' });
const tok = makeTokenOp(owner, { net: NET, op: 'create', a: { symbol: 'GOLD', name: 'Gold', decimals: 2, supply: 10, max: null, mintable: true } }, WORK);
const rop = makeRandOp(owner, { net: NET, op: 'commit', a: { c: hash('ab'.repeat(32)), note: 'draw' } }, WORK);
const mint = { v: val.pub, outs: [], fee: 0, rec: 0 };
const sealA = makeSeal(val, { net: NET, h: 1, prev: NET, r: 0, xs: [x1.z], mint, time: Date.now() });
const sealB = makeSeal(val, { net: NET, h: 1, prev: NET, r: 0, xs: [], mint, time: Date.now() + 1 });
const vote = makeVote(val, { net: NET, h: 1, r: 0, kind: 'pre', key: sealKey(sealA) });
const ev = makeProposalEvidence(NET, sealA, sealB);
const set = [{ pub: val.pub, weight: 1 }];
const ctx = { net: NET, validators: set };

const NASTY = [null, undefined, 0, -1, 1.5, NaN, Infinity, -Infinity, 2 ** 53, -(2 ** 60), '', 'x', '0'.repeat(96), 'z'.repeat(100_000), [], [[1, 2]], [[2, 1]], [[-5, 3]], {}, { a: 1 }, true, false, '__proto__', { __proto__: { polluted: 1 } }, '\u0000', '~k0', '~b', [null], [[1, 2 ** 60]]];

function mutate(o, depth = 0) {
  if (o === null || typeof o !== 'object') return rnd() < 0.5 ? pick(NASTY) : o;
  const c = Array.isArray(o) ? [...o] : { ...o };
  const keys = Object.keys(c);
  const n = 1 + Math.floor(rnd() * 3);
  for (let k = 0; k < n; k++) {
    const r = rnd();
    if (!keys.length || r < 0.1) { c[pick(['extra', 'z', 'v', '0', 'kind'])] = pick(NASTY); continue; }
    const key = pick(keys);
    if (r < 0.25) delete c[key];
    else if (r < 0.5 && depth < 3 && c[key] && typeof c[key] === 'object') c[key] = mutate(c[key], depth + 1);
    else if (r < 0.65 && typeof c[key] === 'string') c[key] = c[key].slice(0, Math.floor(rnd() * c[key].length)) + pick(['', '0', 'g', 'ä', '‮']);
    else if (r < 0.75 && typeof c[key] === 'number') c[key] = c[key] + pick([1, -1, 1e9, -1e18, 0.5]);
    else c[key] = pick(NASTY);
  }
  return c;
}

const CHECKS = [
  ['X', x1, (o) => checkX(o, WORK)],
  ['rank', rank, (o) => checkRankOp(o, WORK)],
  ['deal', esc, (o) => checkEscrowOp(o, WORK)],
  ['X with reference', xm, (o) => checkX(o, WORK)],
  ['token', tok, (o) => checkTokenOp(o, WORK)],
  ['randomness', rop, (o) => checkRandOp(o, WORK)],
  ['seal', sealA, (o) => checkSeal(o, ctx)],
  ['vote', vote, (o) => checkVote(o, ctx)],
  ['evidence', ev, (o) => checkEvidence(o, () => ctx)],
];

let crashes = 0, accepted = 0, refused = 0;
const crash = (what, o, e) => { if (crashes++ < 8) console.log(`  ✗ ${what}: ${e?.constructor?.name} ${e?.message}\n    ${JSON.stringify(o)?.slice(0, 300)}`); };

// 1) the checks themselves
for (const [name, good, fn] of CHECKS) {
  try { fn(good); } catch (e) { console.log(`  ✗ real sample «${name}» did not pass: ${e.message}`); crashes++; }
  for (let i = 0; i < N; i++) {
    const bad = mutate(good);
    try { fn(bad); accepted++; } catch (e) { if (e instanceof XError || e?.kind) refused++; else crash(name, bad, e); }
  }
}
console.log(`  checks: ${refused} refused, ${accepted} accepted (a change that did not touch the substance), crashes: ${crashes}`);

// 2) node in memory: receive() does not throw and does not break the state
const node = new XNode({ id: 'fuzz', port: 0, config, file: null });
const before = node.stateDigest();
let nodeCrash = 0;
const samples = [x1, xm, rank, esc, tok, rop, sealA, vote, ev];
for (let i = 0; i < N; i++) {
  const bad = mutate(pick(samples));
  try {
    const r = node.receive(bad);
    if (!r || typeof r.status !== 'string') { nodeCrash++; crash('receive without a status', bad, new Error(String(r))); }
  } catch (e) { nodeCrash++; crash('receive', bad, e); }
}
const after = node.stateDigest();
console.log(`  node: ${N} broken objects, exceptions: ${nodeCrash}, final state ${before === after ? 'unchanged' : 'CHANGED'}`);

// 3) checkpoint encoding: there and back without loss
let codecBad = 0;
for (let i = 0; i < 500; i++) {
  const v = { m: new Map([[pick(['a', 'b']), mutate({ q: 1, w: [1, 2] })]]), s: new Set([rnd(), 'k']), n: pick([1, Infinity, -Infinity, 0]) };
  const back = decode(JSON.parse(JSON.stringify(encode(v))));
  if (JSON.stringify(encode(back)) !== JSON.stringify(encode(v))) codecBad++;
}
console.log(`  checkpoint: 500 round-trip encodings, mismatches: ${codecBad}`);

const ok = crashes === 0 && nodeCrash === 0 && before === after && codecBad === 0;
console.log(ok ? '\n✓ fuzzing: no crashes' : '\n✗ fuzzing found problems');
process.exit(ok ? 0 : 1);
