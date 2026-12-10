// xchain · check of the network layer (encrypted channel, identity, attacks). Separate from the network:
//   node p2ptest.mjs
import net from 'node:net';
import { P2P } from './src/p2p.mjs';
import { encode } from './src/wire.mjs';

const C = { red: '\x1b[31m', green: '\x1b[32m', cyan: '\x1b[36m', reset: '\x1b[0m' };
let pass = 0, fail = 0;
const ok = (c, m) => { c ? pass++ : fail++; console.log(`   ${c ? C.green + '✓' : C.red + '✗'} ${m}${C.reset}`); };
const step = (s) => console.log(`\n${C.cyan}${s}${C.reset}`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const until = async (f, ms = 8000) => { const t0 = Date.now(); while (Date.now() - t0 < ms) { if (f()) return true; await sleep(100); } return false; };
const NET = 'a'.repeat(96);
const logs = [];
const mk = (name, port, opts = {}) => { const p = new P2P({ id: name, port, netId: opts.net ?? NET, bootstrap: opts.bootstrap ?? [], host: '127.0.0.1' }); p.on('log', (m) => logs.push(`${name}: ${m}`)); p.start(); return p; };

step('1) two nodes: X25519 + ML-KEM-1024 handshake, message exchange');
const A = mk('alpha', 19401);
const B = mk('beta', 19402, { bootstrap: ['127.0.0.1:19401'] });
const got = [];
A.on('msg', (p, m) => got.push(['A', p.name, m]));
B.on('msg', (p, m) => got.push(['B', p.name, m]));
ok(await until(() => A.peers.size === 1 && B.peers.size === 1), 'connected and passed AUTH');
const pa = [...A.peers.values()][0], pb = [...B.peers.values()][0];
ok(pa.id === B.id && pb.id === A.id, `peer id = fingerprint of its identity key (${pa.id}), not the name`);
ok(Boolean(pa.tx && pa.rx) && !pa.eph, 'channel keys are there, ephemeral keys already erased');
B.send(pb, { t: 'X', x: { hello: 'world' } });
ok(await until(() => got.some(([w, n, m]) => w === 'A' && n === 'beta' && m.x?.hello === 'world')), 'the message arrived over the encrypted channel');

step('2) eavesdropping: only ciphertext on TCP');
{
  // a separate eavesdropping middleman: forwards the bytes and looks for plain text
  const seen = [];
  const relay = net.createServer((c) => {
    const up = net.connect(19401, '127.0.0.1');
    c.on('data', (d) => { seen.push(d); up.write(d); });
    up.on('data', (d) => { seen.push(d); c.write(d); });
    c.on('error', () => {}); up.on('error', () => {});
    c.on('close', () => up.destroy()); up.on('close', () => c.destroy());
  }).listen(19409, '127.0.0.1');
  const E = mk('eve-client', 19403, { bootstrap: ['127.0.0.1:19409'] });
  await until(() => [...E.peers.values()].length === 1);
  const pe = [...E.peers.values()][0];
  E.send(pe, { t: 'X', x: { secret: 'TOP-SECRET-PAYLOAD' } });
  await sleep(500);
  const all = Buffer.concat(seen).toString('latin1');
  ok(all.includes('HELLO') && !all.includes('TOP-SECRET-PAYLOAD'), 'only HELLO/KEM go in the clear; message contents are not visible');
  E.stop(); relay.close();
}

step('3) attacks on the channel');
const rawConnect = (port) => new Promise((res) => { const s = net.connect(port, '127.0.0.1', () => res(s)); s.on('error', () => {}); s.resume(); });
{
  // another network
  const W = mk('wrongnet', 19404, { net: 'b'.repeat(96), bootstrap: ['127.0.0.1:19401'] });
  await sleep(1500);
  ok(W.peers.size === 0 && logs.some((l) => l.includes('another network')), 'a node of another network (different genesis) — refused');
  W.stop();
}
{
  // plain text instead of ciphertext after the handshake: a «middleman» changes a byte in an encrypted frame
  let flip = false;
  const relay = net.createServer((c) => {
    const up = net.connect(19401, '127.0.0.1');
    let n = 0;
    c.on('data', (d) => { n++; if (flip && d.length > 30) { d = Buffer.from(d); d[d.length - 5] ^= 1; } up.write(d); });
    up.on('data', (d) => c.write(d));
    c.on('error', () => {}); up.on('error', () => {});
    c.on('close', () => up.destroy()); up.on('close', () => c.destroy());
  }).listen(19410, '127.0.0.1');
  const M = mk('mitm-victim', 19405, { bootstrap: ['127.0.0.1:19410'] });
  await until(() => M.peers.size === 1);
  flip = true;
  const before = A.peers.size;
  M.send([...M.peers.values()][0], { t: 'X', x: { pay: 1 } });
  ok(await until(() => logs.some((l) => l.includes('does not decrypt'))), 'a frame changed on the way — disconnect («does not decrypt»)');
  M.stop(); relay.close();
  await sleep(300);
  ok(A.peers.size <= before, 'the tampered connection did not stay');
}
{
  // a silent socket
  const s = await rawConnect(19401);
  let closed = false; s.on('close', () => { closed = true; });
  ok(await until(() => closed, 10_000), 'a silent connection is closed within ≤ 8 s (no handshake)');
}
{
  // plain messages without a handshake
  const s = await rawConnect(19401);
  let closed = false; s.on('close', () => { closed = true; });
  s.write(encode({ t: 'X', x: { evil: 1 } }));
  ok(await until(() => closed, 3000), 'messages without a handshake — disconnect');
}
{
  // a forged HELLO: the right network, but garbage keys
  const s = await rawConnect(19401);
  let closed = false; s.on('close', () => { closed = true; });
  s.write(encode({ t: 'HELLO', proto: 'xchain/3', net: NET, name: 'fake', addr: null, x: 'AAAA', k: 'AAAA', id: 'AAAA' }));
  ok(await until(() => closed, 3000), 'HELLO with garbage keys — disconnect');
}
{
  // an impostor: connects as «beta» by name, but its id still comes from its key
  const F = mk('beta', 19406, { bootstrap: ['127.0.0.1:19401'] });
  await until(() => F.peers.size === 1);
  const ids = [...A.peers.values()].map((p) => p.id);
  ok(ids.includes(B.id) && ids.includes(F.id) && F.id !== B.id, 'the same name «beta» — a different id: the real beta cannot be replaced');
  F.stop();
}

step('4) peer discovery: C knows only A — finds B through PEERS');
{
  const C3 = mk('gamma', 19407, { bootstrap: ['127.0.0.1:19401'] });
  ok(await until(() => [...C3.peers.values()].some((p) => p.id === B.id), 10_000), 'gamma connected to beta by itself');
  C3.stop();
}

A.stop(); B.stop();
console.log(`\n${fail ? C.red : C.green}${pass} ✓ / ${fail} ✗${C.reset}`);
setTimeout(() => process.exit(fail ? 1 : 0), 300);
