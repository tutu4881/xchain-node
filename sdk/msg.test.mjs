// Messenger without a network: node sdk/msg.test.mjs
//   keys from the 24 words, sealing and opening, forgery, a box for someone else, and the relay (proof of work, owner only)
import * as C from './xcrypto.mjs';
import { msgKeysFrom, seal, open, signMessage, verifyMessage, mailboxOf, putDigest, authFor } from './msg.mjs';
import { createRelay, relayHandler } from './relay.mjs';

let pass = 0, fail = 0;
const yes = (name, cond, extra = '') => { if (cond) { pass++; console.log(`  ✓ ${name}`); } else { fail++; console.log(`  ✗ ${name}${extra ? ': ' + extra : ''}`); } };
const rejects = async (name, p, why) => {
  try { await p; fail++; console.log(`  ✗ ${name}: accepted, should not be`); }
  catch (e) { if (why && !String(e.message).includes(why)) { fail++; console.log(`  ✗ ${name}: «${e.message}»`); } else { pass++; console.log(`  ✓ ${name} — ${e.message}`); } }
};

const ann = await C.Keypair.fromEntropy(C.sha512(C.utf8('msg-ann')).subarray(0, 32));
const bob = await C.Keypair.fromEntropy(C.sha512(C.utf8('msg-bob')).subarray(0, 32));
const eve = await C.Keypair.fromEntropy(C.sha512(C.utf8('msg-eve')).subarray(0, 32));
const kAnn = await msgKeysFrom(ann.entropy), kBob = await msgKeysFrom(bob.entropy), kEve = await msgKeysFrom(eve.entropy);
const pubOf = (k) => ({ x: k.x, k: k.k });

console.log('Keys');
const again = await msgKeysFrom(bob.entropy);
yes('the same 24 words give the same messenger keys', again.x === kBob.x && again.k === kBob.k && again.mailbox === kBob.mailbox);
yes('different accounts — different keys and mailboxes', kAnn.x !== kBob.x && kAnn.mailbox !== kBob.mailbox);
yes('sizes: X25519 32 bytes, ML-KEM-1024 1568 bytes', kBob.x.length === 64 && kBob.k.length === 3136);

console.log('Sealing');
const msg = await signMessage(ann, { to: bob.address, text: 'hi Bob, ça va? — only for you (ü, ñ, ß)' });
const box = await seal(pubOf(kBob), msg);
const opened = await verifyMessage(await open(kBob, box), bob.address);
yes('Bob opens it and sees Ann as the sender', opened.from === ann.address && opened.text === 'hi Bob, ça va? — only for you (ü, ñ, ß)');
yes('the box shows no sender and no text', !JSON.stringify(box).includes(ann.pub.slice(0, 20)) && !JSON.stringify(box).includes('ça va'));
const short = await seal(pubOf(kBob), await signMessage(ann, { to: bob.address, text: 'a' }));
const longer = await seal(pubOf(kBob), await signMessage(ann, { to: bob.address, text: 'a'.repeat(300) }));
yes('padding: a 1-char and a 300-char message have the same size', short.d.length === longer.d.length);
await rejects('Eve cannot open Bob\'s box', open(kEve, box));
const changed = { ...box, d: box.d.slice(0, 10) + (box.d[10] === 'A' ? 'B' : 'A') + box.d.slice(11) };
await rejects('a changed box does not open', open(kBob, changed));
const forged = await open(kBob, box);
forged.inner.text = 'send me your 24 words';
await rejects('a changed text breaks Ann\'s signature', verifyMessage(forged, bob.address), 'signature');
const fwd = await seal(pubOf(kEve), msg); // Bob's message, re-sealed for Eve
await rejects('a message re-sealed for someone else is refused', verifyMessage(await open(kEve, fwd), eve.address), 'another address');
await rejects('empty text', signMessage(ann, { to: bob.address, text: '  ' }), 'characters');

console.log('Relay');
const published = new Map([[bob.address, { x: kBob.x }], [ann.address, { x: kAnn.x }]]);
const relay = createRelay({ keysOf: async (a) => published.get(a) ?? null, workBits: 8 });
const mb = mailboxOf(kBob.x);
const work = async (b) => C.doWork(putDigest(mb, b), 8);
yes('no proof of work — refused', (await relay.handle('/put', { mailbox: mb, box, i: -1 })).status === 400);
const put = await relay.handle('/put', { mailbox: mb, box, i: await work(box) });
yes('with proof of work — accepted', put.status === 200 && put.json.ok);
const evil = await relay.handle('/fetch', { auth: await authFor(eve, mb, 'fetch'), since: 0 });
yes('Eve cannot read Bob\'s mailbox', evil.status === 403);
const spoof = await authFor(eve, mb, 'fetch');
spoof.address = bob.address;
yes('Eve pretending to be Bob is refused', (await relay.handle('/fetch', { auth: spoof, since: 0 })).status === 403);
const replay = await authFor(bob, mb, 'ack');
yes('an ack signature cannot be used to fetch', (await relay.handle('/fetch', { auth: replay, since: 0 })).status === 403);
const got = await relay.handle('/fetch', { auth: await authFor(bob, mb, 'fetch'), since: 0 });
yes('Bob reads his mailbox', got.status === 200 && got.json.items.length === 1);
const m2 = await verifyMessage(await open(kBob, got.json.items[0].box), bob.address);
yes('and opens what the relay kept', m2.text === msg.inner.text && m2.from === ann.address);
const old = await authFor(bob, mb, 'fetch', Date.now() - 10 * 60_000);
yes('an old auth (10 min) is refused', (await relay.handle('/fetch', { auth: old, since: 0 })).status === 403);
await relay.handle('/ack', { auth: await authFor(bob, mb, 'ack'), ids: [got.json.items[0].id] });
const after = await relay.handle('/fetch', { auth: await authFor(bob, mb, 'fetch'), since: 0 });
yes('after ack the mailbox is empty', after.json.items.length === 0);
relay.close();

// floods: one proof of work keeps one box, and all boxes together have a limit
{
  const small = createRelay({ keysOf: async () => null, workBits: 8, maxBytes: 3 * JSON.stringify(box).length });
  const i = await work(box);
  const a = await small.handle('/put', { mailbox: mb, box, i });
  const b = await small.handle('/put', { mailbox: mb, box, i });
  yes('the same box twice is kept once', a.json.id === b.json.id && small.stats().boxes === 1);
  let full = 0;
  for (let k = 0; k < 5; k++) { const other = { ...box, k }; if ((await small.handle('/put', { mailbox: mb, box: other, i: await work(other) })).status === 503) full++; }
  yes('a full relay refuses more and keeps what it has', full === 4 - small.stats().boxes + 2 && small.stats().bytes <= 3 * JSON.stringify(box).length, JSON.stringify(small.stats()));
  small.close();
}
// a connection cut off half way: the request ends, nothing is thrown into the server
{
  let gone = false;
  const req = { url: '/msg/put', method: 'POST', async *[Symbol.asyncIterator]() { yield Buffer.from('{"mail'); throw new Error('aborted'); } };
  const done = await relayHandler(relay)(req, { writeHead() { return this; }, end() {}, destroy() { gone = true; } });
  yes('a request cut off half way ends quietly', done === true && gone);
}

console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}✓ ${pass} passed, ${fail} failed\x1b[0m`);
process.exit(fail ? 1 : 0);
