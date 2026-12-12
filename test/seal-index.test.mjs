// xchain · a start from the index of old seals: node test/seal-index.test.mjs
//   Below the checkpoint a node reads the index (src/store.mjs) instead of the whole journal. Whatever happens to the
//   index, the node must come up with exactly the same state and the same seals: a bad index is thrown away.
process.env.XCHAIN_SNAP_EVERY = '20';
import { copyFileSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync, appendFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
const { Keypair, canon, hash } = await import('../src/crypto.mjs');
const { makeGenesis } = await import('../src/x.mjs');
const { makeSeal, makeVote, sealKey, proposerFor, genesisSet } = await import('../src/seal.mjs');
const { XNode } = await import('../src/xnode.mjs');

let pass = 0, fail = 0;
const yes = (name, cond, extra = '') => { if (cond) { pass++; console.log(`  ✓ ${name}`); } else { fail++; console.log(`  ✗ ${name}${extra ? ': ' + extra : ''}`); } };
const dir = mkdtempSync(join(tmpdir(), 'xidx-'));
const owner = new Keypair('idx-owner', Buffer.alloc(32, 11));
const vals = [1, 2, 3, 4].map((i) => new Keypair(`idx-v${i}`, Buffer.alloc(32, 20 + i)));
const T0 = Date.now() - 3_600_000;

function chain(name, rules) {
  const config = { genesis: makeGenesis({ to: owner.address, ranges: [[1, 1_000_000]], time: T0 }), validators: vals.map((v, i) => ({ name: `v${i + 1}`, pub: v.pub })), work: 4, rules: { dev: true, ...rules } };
  const base = join(dir, name);
  const open = () => new XNode({ id: 'idx', port: 0, config, file: `${base}.json` });
  // n more seals, signed by the first `signers` validators only
  const grow = (node, n, signers) => {
    for (let k = 0; k < n; k++) {
      const h = node.seals.length + 1, set = node.validatorsFor(h), who = vals.slice(0, signers);
      let r = 0, v; while (!(v = who.find((x) => x.pub === proposerFor(set, h, r)))) r++;
      const time = node.lastSealTime() + 1000;
      const { mint, next } = node.draftSeal({ h, r, xs: [], v: v.pub, time });
      const seal = makeSeal(v, { net: node.net, h, prev: node.lastSealId(), r, xs: [], next, mint, time });
      node.finalize(seal, who.map((x) => makeVote(x, { net: node.net, h, r, kind: 'com', key: sealKey(seal) })));
    }
  };
  // everything a node knows and serves, as one fingerprint
  const print = (node) => hash(node.stateDigest() + node.seals.map((_, i) => hash(canon(node.sealEntry(i)))).join('') + [...node.sealOf].length);
  const again = () => { const n = open(); const p = print(n); return { n, p, how: n.loadSummary, warn: n.loadWarning, close: () => n.store.close() }; };
  return { base, open, grow, print, again, idx: `${base}.seals.idx.jsonl`, snap: `${base}.snap.json`, log: `${base}.seals.jsonl` };
}
const fast = (a) => / and its index/.test(a.how) && !a.warn;

console.log('a chain with epoch changes');
const A = chain('a', { epochMs: 15_000 });
let n = A.open();
A.grow(n, 70, 4);
let want = A.print(n);
n.store.close();
yes('the checkpoint leaves an index behind', existsSync(A.idx) && n.seals.some((s) => s.seal.next));
let a = A.again(); a.close();
yes('a start reads it and comes to the same state and seals', fast(a) && a.p === want, a.how);
a = A.again(); A.grow(a.n, 25, 4); want = A.print(a.n); a.close();
a = A.again(); a.close();
yes('…also after the chain went on', fast(a) && a.p === want && a.n.seals.length === 95, a.how);

console.log('a bad index is thrown away');
const good = readFileSync(A.idx, 'utf8');
const broken = async (name, text, note) => {
  writeFileSync(A.idx, text);
  const b = A.again(); b.close();
  const c = A.again(); c.close();
  yes(`${name}: full read, same state`, !/ and its index/.test(b.how) && /index thrown away/.test(b.how) && b.p === want, b.how);
  yes('…and the next start is fast again', fast(c) && c.p === want, c.how);
};
const lines = good.split('\n');
const at = lines.findIndex((l) => l.includes('"h":40,'));
await broken('cut in half', good.slice(0, good.length >> 1));
await broken('another round written into a seal', lines.map((l, i) => (i === at ? l.replace(/"r":(\d+)/, (m, r) => `"r":${+r + 1}`) : l)).join('\n'));
await broken('a seal left out', lines.filter((_, i) => i !== at).join('\n'));
await broken('places in the journal that are not right', good.replace(/"o":(\d+)/g, (m, o) => `"o":${+o + 7}`));
rmSync(A.idx);
a = A.again(); a.close();
yes('no index at all: the same state, and it is written for next time', !/ and its index/.test(a.how) && a.p === want && existsSync(A.idx));
appendFileSync(A.idx, '{"o":12,"l":3'); // the power went out while the index was being written
a = A.again(); a.close();
yes('an unfinished last line does not matter', fast(a) && a.p === want, a.how);

console.log('index and checkpoint out of step');
copyFileSync(A.snap, `${A.snap}.old`);
a = A.again(); A.grow(a.n, 30, 4); want = A.print(a.n); a.close();
copyFileSync(`${A.snap}.old`, A.snap); // the index reaches further than the checkpoint
a = A.again();
yes('an index ahead of the checkpoint is used up to it', fast(a) && a.p === want, a.how);
A.grow(a.n, 25, 4); want = A.print(a.n); a.close();
a = A.again(); a.close();
yes('…and goes on from there', fast(a) && a.p === want, a.how);
a = A.again(); a.n.compactNow(); a.close();
a = A.again(); a.close();
yes('after the journal is rewritten the index matches it again', fast(a) && a.p === want, a.how);

console.log('a validator key that first appears after the checkpoint');
const B = chain('b', { epochMs: 86_400_000 });
n = B.open();
B.grow(n, 45, 3);
const snapAt = n.lastSnapAt;
n.store.close();
a = B.again(); B.grow(a.n, 6, 4); want = B.print(a.n); a.close();
a = B.again();
yes('its key line is read from the journal after the index', fast(a) && a.p === want && a.n.lastSnapAt === snapAt, a.how);
B.grow(a.n, 30, 4); want = B.print(a.n); a.close();
a = B.again(); a.close();
yes('…and from the index once the next checkpoint covers it', fast(a) && a.p === want && a.n.lastSnapAt > snapAt, a.how);

rmSync(dir, { recursive: true, force: true });
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
