// xchain · who is blamed for missed turns: node test/misses.test.mjs
//   Audit L-5: until protocol 5 every round without a seal was a miss for its author, also when the whole network stood
//   still. Protocol 5: a seal that needed 3 failed rounds or more counts for nobody, and one seal gives a validator at
//   most one turn and one miss. The numbers here are the main network's epoch 65 (seal #23802 needed 16 rounds while
//   node1, 53 % of stake, restarted).
import { Keypair } from '../src/crypto.mjs';
import { makeGenesis } from '../src/x.mjs';
import { proposerFor } from '../src/seal.mjs';
import { MISS_VERSION } from '../src/params.mjs';
import { XNode } from '../src/xnode.mjs';

let pass = 0, fail = 0;
const yes = (name, cond, extra = '') => { if (cond) { pass++; console.log(`  ✓ ${name}`); } else { fail++; console.log(`  ✗ ${name}${extra ? ': ' + extra : ''}`); } };

const owner = new Keypair('miss-owner', Buffer.alloc(32, 5));
const names = ['node1', 'NodeSafe', 'CodeBlockLabs', 'Vinjan', 'OneNov'];
const weights = [100_000_000, 45_360_000, 43_343_783, 1_000_000, 1_000_000];
const keys = names.map((n, i) => new Keypair(`miss-${n}`, Buffer.alloc(32, 60 + i)));
const set = keys.map((k, i) => ({ pub: k.pub, weight: weights[i] }));
const pub = Object.fromEntries(names.map((n, i) => [n, keys[i].pub]));
const genesis = makeGenesis({ to: owner.address, ranges: [[1, 1_000_000]], time: Date.now() - 60_000 });
const node = new XNode({ id: 'miss', port: 0, config: { genesis, validators: [{ name: 'node1', pub: pub.node1 }], work: 4, rules: { dev: true } }, file: null });
node.vsets = new Map([[0, set]]);

// count(version, seals) → { name: 'misses/turns' }
const count = (version, seals) => {
  node.netVersion = version;
  node.seals = seals.map((s) => ({ seal: s, votes: null }));
  const st = node.missesInEpoch(seals.at(-1).h);
  return { st, of: (n) => { const e = st.get(pub[n]); return e ? `${e.misses}/${e.turns}` : '0/0'; }, benched: node.benchedOf(st).map((p) => names[keys.findIndex((k) => k.pub === p)]) };
};
const seal = (h, r, author) => ({ h, r, mint: { v: author } });
const authorAt = (h, r) => proposerFor(set, h, r);

console.log('the real seal #23802 (16 rounds while node1 restarted)');
{
  const stall = [seal(23802, 16, pub.node1)];
  const before = count(MISS_VERSION - 1, stall);
  yes('the schedule matches the main network: CodeBlockLabs had rounds 3, 4, 7, 8 and 10', [3, 4, 7, 8, 10].every((r) => authorAt(23802, r) === pub.CodeBlockLabs));
  yes('before protocol 5: 5 misses for CodeBlockLabs, 3 for NodeSafe', before.of('CodeBlockLabs').startsWith('5/') && before.of('NodeSafe').startsWith('3/'), `${before.of('CodeBlockLabs')} ${before.of('NodeSafe')}`);
  const after = count(MISS_VERSION, stall);
  yes('from protocol 5: the stall counts for nobody', after.st.size === 0, JSON.stringify([...after.st]));
}

console.log('a validator that is really offline');
{
  const offline = pub.CodeBlockLabs;
  const seals = [];
  for (let h = 30_001; h <= 30_360; h++) { let r = 0; while (authorAt(h, r) === offline) r++; seals.push(seal(h, r, authorAt(h, r))); }
  const a = count(MISS_VERSION, seals);
  yes('its turns are missed and it is benched', a.benched.length === 1 && a.benched[0] === 'CodeBlockLabs', `${a.of('CodeBlockLabs')} benched: ${a.benched}`);
  yes('nobody else is blamed', names.filter((n) => n !== 'CodeBlockLabs').every((n) => (a.st.get(pub[n])?.misses ?? 0) === 0));
}

console.log('one seal, one miss at most');
{
  let h = 40_000;
  while (!(authorAt(h, 0) === pub.NodeSafe && authorAt(h, 1) === pub.NodeSafe && authorAt(h, 2) !== pub.NodeSafe)) h++;
  const s = [seal(h, 2, authorAt(h, 2))];
  yes('before protocol 5 two failed rounds of one validator were two misses', count(MISS_VERSION - 1, s).of('NodeSafe') === '2/2');
  yes('from protocol 5 they are one', count(MISS_VERSION, s).of('NodeSafe') === '1/1');
  let g = 50_000;
  while (!(authorAt(g, 0) === pub.NodeSafe && authorAt(g, 1) !== pub.NodeSafe)) g++;
  const one = count(MISS_VERSION, [seal(g, 1, authorAt(g, 1))]);
  yes('an ordinary missed turn still counts', one.of('NodeSafe') === '1/1');
  const own = count(MISS_VERSION, [seal(h, 2, pub.NodeSafe)]);
  yes('an author whose content was sealed in a later round is not blamed', own.of('NodeSafe') === '0/1', own.of('NodeSafe'));
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
