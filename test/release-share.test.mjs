// xchain · signed releases passed from node to node: node test/release-share.test.mjs
//   A has a signed release, B and C have none and no site answers; B gets it from A, C from B (gossip), byte for byte.
//   A manifest the release key did not sign is refused. Peers learn each other's public API (GET /nodes).
import { mkdtempSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { randomBytes, createHash } from 'node:crypto';
import { P2P } from '../src/p2p.mjs';
import { Keypair } from '../src/crypto.mjs';
import { signManifest, checkManifest } from '../src/release.mjs';
import { startUpdater, updateDir } from '../src/update.mjs';

let pass = 0, fail = 0;
const yes = (name, cond, extra = '') => { if (cond) { pass++; console.log(`  ✓ ${name}`); } else { fail++; console.log(`  ✗ ${name}${extra ? ': ' + extra : ''}`); } };
const until = async (cond, ms = 15_000) => { const t = Date.now(); while (!cond() && Date.now() - t < ms) await new Promise((r) => setTimeout(r, 50)); return cond(); };

process.env.XCHAIN_UPDATE_URL = 'http://127.0.0.1:9'; // no site answers
process.env.XCHAIN_UPDATE_FIRST_MS = '600000';
const key = new Keypair('release-test');
const pkg = randomBytes(1_300_000); // three parts
const m = signManifest(key, { build: 1900000000, sha384: createHash('sha384').update(pkg).digest('hex'), size: pkg.length, published: Date.now(), notes: 'test' });
yes('the test manifest is signed by the test key', checkManifest(m, key.pub) === null);

const net = 'f'.repeat(96);
const base = 47100 + Math.floor(Math.random() * 500);
const dirs = [];
const logs = { a: [], b: [], c: [] };
function mk(name, i, peers, api) {
  const data = mkdtempSync(join(tmpdir(), `xrel-${name}-`));
  dirs.push(data);
  const p2p = new P2P({ id: name, port: base + i, netId: net, bootstrap: peers.map((k) => base + k), api });
  const node = { p2p };
  p2p.on('msg', (p, msg) => { if (/^REL/.test(msg.t) && node.onRelease) node.onRelease(p, msg); });
  return { p2p, node, data, name };
}
const A = mk('a', 0, [], 'https://a.example.org');
const B = mk('b', 1, [0], null);
const C = mk('c', 2, [1], 'https://c.example.org:8443');

// A holds the release before it starts (as if it had fetched it from a site earlier).
const { mkdirSync, writeFileSync } = await import('node:fs');
mkdirSync(join(updateDir(A.data), 'share'), { recursive: true });
writeFileSync(join(updateDir(A.data), 'share', 'xchain-node.tar.gz'), pkg);
writeFileSync(join(updateDir(A.data), 'share', 'release.json'), JSON.stringify(m));

const ups = [];
for (const n of [A, B, C]) {
  ups.push(startUpdater({ root: n.data, data: n.data, log: (t) => logs[n.name].push(t), node: n.node, install: false, pub: key.pub }));
  n.p2p.start();
}

console.log('Passing a release on');
yes('A offers the release it keeps', ups[0].shared()?.build === m.build);
yes('B gets it from A', await until(() => ups[1].shared()?.build === m.build), logs.b.join(' | '));
yes('C (started next to B, not A) gets it too', await until(() => ups[2].shared()?.build === m.build), logs.c.join(' | '));
const got = (n) => { const f = join(updateDir(n.data), 'share', 'xchain-node.tar.gz'); return existsSync(f) ? readFileSync(f) : Buffer.alloc(0); };
yes('B and C keep exactly the signed bytes', got(B).equals(pkg) && got(C).equals(pkg));


console.log('Public APIs');
const apiOf = (n, name) => [...n.p2p.peers.values()].find((p) => p.name === name)?.api ?? null;
yes('B learns A’s public API from its HELLO', apiOf(B, 'a') === 'https://a.example.org');
yes('B learns C’s public API (with a port)', apiOf(B, 'c') === 'https://c.example.org:8443');
yes('A sees no API for B (B has none)', apiOf(A, 'b') === null);

console.log('A forged manifest');
const D = mk('d', 3, [0], null);
const fake = { ...m, build: m.build + 1 }; // a manifest the key never signed
const upD = startUpdater({ root: D.data, data: D.data, log: (t) => logs.c.push(t), node: D.node, install: false, pub: key.pub });
D.p2p.start();
await until(() => [...D.p2p.peers.values()].length > 0);
const peerA = [...D.p2p.peers.values()][0];
const strikes = peerA.strikes;
D.node.onRelease(peerA, { t: 'REL', m: fake });
yes('an unsigned manifest from a peer is refused (strike)', peerA.strikes === strikes + 1);
await until(() => upD.shared()?.build === m.build);
yes('D still gets the genuine release', got(D).equals(pkg));

for (const n of [A, B, C, D]) n.p2p.stop();
for (const d of dirs) rmSync(d, { recursive: true, force: true });
console.log(`\n${fail ? '✗' : '✓'} ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
