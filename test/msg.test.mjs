// xchain · messenger as a chain tool, without a network: node test/msg.test.mjs
//   messenger keys in a profile (old profiles unchanged), relays anyone opens with a deposit, the version gate
import { createHash, randomBytes } from 'node:crypto';
import { Keypair } from '../src/crypto.mjs';
import { makeProfile, checkProfile } from '../src/profile.mjs';
import { padIdOf, emptyTokens } from '../src/tokens.mjs';
import { XNode } from '../src/xnode.mjs';

const WORK = 4;
const NET = 'a'.repeat(96);
const kp = (n) => new Keypair(n, createHash('sha256').update(n).digest());
let pass = 0, fail = 0;
const yes = (name, cond, extra = '') => { if (cond) { pass++; console.log(`  ✓ ${name}`); } else { fail++; console.log(`  ✗ ${name}${extra ? ': ' + extra : ''}`); } };
const throws = (name, fn, why) => {
  try { fn(); fail++; console.log(`  ✗ ${name}: accepted, should not be`); }
  catch (e) {
    if (why && !e.message.includes(why)) { fail++; console.log(`  ✗ ${name}: «${e.message}» (expected «${why}»)`); }
    else { pass++; console.log(`  ✓ ${name} — ${e.message}`); }
  }
};

const shop = kp('m-shop'), mini = kp('m-mini'), ann = kp('m-ann'), nonick = kp('m-nonick');
const nickOf = new Map([[shop.address, 'shop'], [mini.address, 'mini'], [ann.address, 'ann']]);
const keys = (relay = null) => ({ x: randomBytes(32).toString('hex'), k: randomBytes(1568).toString('hex'), relay });
// relays are opened with a deposit (test/open.test.mjs); here only the registry matters
const SHOP = padIdOf(shop.address), MINI = padIdOf(mini.address);
const tokens = emptyTokens();
tokens.relays = new Map([[SHOP, { id: SHOP, owner: shop.address, url: 'https://relay.shop.example', at: 0, deposit: 100_000 }]]);

console.log('Keys in a profile');
const old = makeProfile(ann, { net: NET, n: 1, name: 'Ann' }, WORK);
yes('a profile without keys keeps the old form', !('msg' in old) && checkProfile(old, WORK) === ann.address);
const p2 = makeProfile(ann, { net: NET, n: 2, name: 'Ann', msg: keys(SHOP) }, WORK);
yes('a profile with keys is valid', checkProfile(p2, WORK) === ann.address && p2.msg.relay === SHOP);
throws('a changed key breaks the signature', () => checkProfile({ ...p2, msg: { ...p2.msg, x: '0'.repeat(64) } }, WORK), 'does not match');
throws('a short ML-KEM key', () => checkProfile(makeProfile(ann, { net: NET, n: 3, msg: { ...keys(), k: 'ab' } }, WORK), WORK), 'ML-KEM-1024');
throws('extra fields in msg', () => checkProfile(makeProfile(ann, { net: NET, n: 3, msg: { ...keys(), y: 1 } }, WORK), WORK), 'fields x, k, relay');
yes('msg: null (remove the keys) is valid', checkProfile(makeProfile(ann, { net: NET, n: 3, msg: null }, WORK), WORK) === ann.address);

console.log('Who may publish keys (the node rule)');
const rule = (o, owner, v = 3) => XNode.prototype.msgProfileProblem.call({ netVersion: v }, o, owner, nickOf, tokens);
yes('ann with a nick and the Shop relay — accepted', rule(p2, ann.address) === null);
yes('version 2 — refused', /protocol version 3/.test(rule(p2, ann.address, 2) ?? ''));
const nn = makeProfile(nonick, { net: NET, n: 1, msg: keys(SHOP) }, WORK);
yes('no nick — refused', /accounts with a nick/.test(rule(nn, nonick.address) ?? ''));
const miniRelay = makeProfile(ann, { net: NET, n: 5, msg: keys(MINI) }, WORK);
yes('a relay nobody opened cannot be named', /no such messenger relay/.test(rule(miniRelay, ann.address) ?? ''));
yes('no relay at all (keys only) — accepted', rule(makeProfile(ann, { net: NET, n: 6, msg: keys(null) }, WORK), ann.address) === null);
yes('removing keys needs no nick', rule(makeProfile(nonick, { net: NET, n: 2, msg: null }, WORK), nonick.address) === null);

console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}✓ ${pass} passed, ${fail} failed\x1b[0m`);
process.exit(fail ? 1 : 0);
