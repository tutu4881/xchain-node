// xchain · what a proposer puts into a seal: node test/candidates.test.mjs
//   Audit 2026-12 (C-2): the seal limit holds for every kind of action, not only transfers. Before, a pile of other
//   actions (randomness records cost only work, from any new key) made every proposal break the seal size rule and the
//   network stopped. Randomness records are now taken only from funded accounts, and only so many wait at once.
import { Keypair } from '../src/crypto.mjs';
import { makeGenesis } from '../src/x.mjs';
import { makeRandOp } from '../src/rand.mjs';
import { XNode } from '../src/xnode.mjs';

let pass = 0, fail = 0;
const yes = (name, cond, extra = '') => { if (cond) { pass++; console.log(`  ✓ ${name}`); } else { fail++; console.log(`  ✗ ${name}${extra ? ': ' + extra : ''}`); } };

const WORK = 4;
const owner = new Keypair('cand-owner', Buffer.alloc(32, 7));
const val = new Keypair('cand-val', Buffer.alloc(32, 9));
const genesis = makeGenesis({ to: owner.address, ranges: [[1, 1_000_000]], time: Date.now() - 60_000 });
const config = { genesis, validators: [{ name: 'val', pub: val.pub }], work: WORK, rules: { dev: true } };
const node = new XNode({ id: 'cand', port: 0, config, file: null });
const net = node.net;
const commit = (kp, i) => makeRandOp(kp, { net, op: 'commit', a: { c: 'c'.repeat(90) + String(i).padStart(6, '0'), note: `draw ${i}` } }, WORK + 3); // + the most a busy node adds

console.log('randomness records at the door');
{
  const stranger = new Keypair('cand-stranger', Buffer.alloc(32, 3));
  const r = node.receive(commit(stranger, 1));
  yes('a key with no XPC cannot add a record', r.status === 'rejected' && /at least/.test(r.error ?? ''), JSON.stringify(r));
  const ok = node.receive(commit(owner, 2));
  yes('a funded account can', ok.status === 'ok', JSON.stringify(ok));
  let last = ok;
  for (let i = 3; i <= 305 && last.status === 'ok'; i++) last = node.receive(commit(owner, i));
  const waiting = [...node.pool.values()].filter((o) => o.kind === 'rand').length;
  yes('at most 300 records wait at once', waiting === 300 && last.status === 'rejected' && /too many/.test(last.error ?? ''), `${waiting} waiting, last ${JSON.stringify(last)}`);
}

console.log('the seal limit holds for every kind');
{
  // Records that got into the pool anyway (from an older node, or before this change): more than the limit.
  for (let i = 1000; i < 1400; i++) { const o = commit(owner, i); node.pool.set(o.z, o); }
  const all = [...node.pool.values()].filter((o) => o.kind === 'rand').length;
  const c = node.sealCandidates();
  yes(`with ${all} records waiting, a proposal takes at most 500`, all > 500 && c.length === 500, `${c.length}`);
  yes('every candidate is distinct', new Set(c).size === c.length);
  const d = node.draftSeal({ h: 1, r: 0, xs: c, v: val.pub, time: Math.max(Date.now(), node.lastSealTime() + 1) });
  yes('the proposer can draft a seal from them', Boolean(d && d.mint));
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
