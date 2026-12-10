// xchain · test of service and rank rules (no network): node test/ranks.test.mjs
import { Keypair } from '../src/crypto.mjs';
import { makeRankOp, applyRank, checkRankOp, emptyRanks, copyRanks, accessOf, titleOf, RANK_TTL } from '../src/ranks.mjs';

const NET = 'a'.repeat(96);
const WORK = 4;
const kp = (n) => new Keypair(n, Buffer.alloc(32, n.charCodeAt(0) + n.length));
const imp = kp('imperator'), ann = kp('ann'), bob = kp('bob'), cat = kp('cat'), dan = kp('dan'), eve = kp('eve'), fay = kp('fay'), gus = kp('gus'), nonick = kp('nonick');
const nickOf = new Map([[imp.address, 'x'], ...[ann, bob, cat, dan, eve, fay, gus].map((k) => [k.address, k.name])]);
const ctx = { imperator: imp.address, nickOf, work: WORK };

let st = emptyRanks();
let t = 1_000_000;
let pass = 0, fail = 0;
const op = (who, o, a = {}) => makeRankOp(who, { net: NET, op: o, a, time: t }, WORK);
const ok = (name, who, o, a) => {
  t += 1000;
  try { const r = applyRank(op(who, o, a), t, st, ctx); pass++; console.log(`  ✓ ${name}`); return r; }
  catch (e) { fail++; console.log(`  ✗ ${name}: ${e.message}`); return null; }
};
const no = (name, who, o, a, why) => {
  t += 1000;
  const before = copyRanks(st);
  try { applyRank(op(who, o, a), t, st, ctx); fail++; console.log(`  ✗ ${name}: accepted, but should not be`); }
  catch (e) {
    if (why && !e.message.includes(why)) { fail++; console.log(`  ✗ ${name}: «${e.message}» (expected «${why}»)`); }
    else { pass++; console.log(`  ✓ ${name} — ${e.message}`); }
  }
  st = before;
};
const eq = (name, got, want) => { if (JSON.stringify(got) === JSON.stringify(want)) { pass++; console.log(`  ✓ ${name}`); } else { fail++; console.log(`  ✗ ${name}: ${JSON.stringify(got)} ≠ ${JSON.stringify(want)}`); } };
const rankOf = (k) => st.ranks.get(k.address)?.rank ?? null;

console.log('Applications');
no('no application without a nick', nonick, 'apply', { name: 'Disk', url: 'https://disk.example', about: '' }, 'no nick');
no('not https', ann, 'apply', { name: 'Disk', url: 'http://disk.example', about: '' }, 'https');
const s1 = ok('ann applies (free)', ann, 'apply', { name: 'Disk', url: 'https://disk.example', about: 'online disk' }).id;
no('a second open application from ann', ann, 'apply', { name: 'Disk2', url: 'https://disk2.example', about: '' }, 'already have an application');
no('ann does not approve herself', ann, 'approve', { service: s1, head: ann.address, rank: 2, level: null }, 'only IMPERATOR');
no('a head without a nick', imp, 'approve', { service: s1, head: nonick.address, rank: 4, level: null }, 'no nick');
no('level outside the TRIBUNUS bounds', imp, 'approve', { service: s1, head: ann.address, rank: 4, level: 30 }, 'from 10 to 24');
ok('IMPERATOR approves: ann — TRIBUNUS', imp, 'approve', { service: s1, head: ann.address, rank: 4, level: null });
eq('ann\'s default level is 10', st.ranks.get(ann.address).level, 10);
no('an application cannot be approved twice', imp, 'approve', { service: s1, head: bob.address, rank: 4, level: null }, 'already been decided');

console.log('IV-service: TRIBUNUS gives no roles');
no('ann (TRIBUNUS) gives CURATOR', ann, 'grant', { service: s1, to: bob.address, rank: 5, level: null }, 'you cannot');
ok('IMPERATOR gives bob CURATOR', imp, 'grant', { service: s1, to: bob.address, rank: 5, level: 3 });
no('IMPERATOR gives TRIBUNUS when the head is TRIBUNUS', imp, 'grant', { service: s1, to: cat.address, rank: 4, level: null }, 'must be lower');

console.log('III-service: PRAEFECTUS gives only V');
ok('IMPERATOR promotes ann to PRAEFECTUS', imp, 'head', { service: s1, to: ann.address, rank: 3, level: 30 });
ok('ann gives cat CURATOR', ann, 'grant', { service: s1, to: cat.address, rank: 5, level: null });
no('ann gives dan TRIBUNUS', ann, 'grant', { service: s1, to: dan.address, rank: 4, level: null }, 'you cannot');
no('ann changes limits (III — only the imperator)', ann, 'limits', { service: s1, limits: { 5: 20 } }, 'only IMPERATOR');
ok('IMPERATOR changes the CURATOR limit to 3', imp, 'limits', { service: s1, limits: { 5: 3 } });
no('a limit below the current holders', imp, 'limits', { service: s1, limits: { 5: 1 } }, 'cannot be lower');

console.log('II-service: CONSUL gives III, IV, V; PRAEFECTUS — IV, V');
ok('IMPERATOR promotes ann to CONSUL', imp, 'head', { service: s1, to: ann.address, rank: 2, level: null });
eq('CONSUL default level is 50', st.ranks.get(ann.address).level, 50);
ok('ann gives dan PRAEFECTUS', ann, 'grant', { service: s1, to: dan.address, rank: 3, level: 40 });
ok('dan (PRAEFECTUS) gives eve TRIBUNUS', dan, 'grant', { service: s1, to: eve.address, rank: 4, level: null });
no('dan gives PRAEFECTUS', dan, 'grant', { service: s1, to: fay.address, rank: 3, level: null }, 'you cannot');
ok('dan gives fay CURATOR', dan, 'grant', { service: s1, to: fay.address, rank: 5, level: null });
no('the CURATOR limit (3) is used up', ann, 'grant', { service: s1, to: gus.address, rank: 5, level: null }, 'the limit');
ok('ann (CONSUL) changes limits herself', ann, 'limits', { service: s1, limits: { 5: 10 } });
ok('ann (CONSUL) names the CURATOR post «Support»', ann, 'titles', { service: s1, titles: { 5: 'Support' } });
eq('post title', titleOf(st.services.get(s1), 5), 'Support');
eq('CONSUL keeps its title', titleOf(st.services.get(s1), 2), 'CONSUL');
no('eve (TRIBUNUS) changes bob\'s level', eve, 'level', { service: s1, to: bob.address, level: 5 }, 'you cannot');
ok('dan changes bob\'s level (CURATOR) to 9', dan, 'level', { service: s1, to: bob.address, level: 9 });
no('CURATOR level 10 — out of bounds', dan, 'level', { service: s1, to: bob.address, level: 10 }, 'from 1 to 9');
no('dan changes the level of an equal/higher one (ann)', dan, 'level', { service: s1, to: ann.address, level: 90 }, 'you cannot');
no('ann changes her own level (the head — only the imperator)', ann, 'level', { service: s1, to: ann.address, level: 90 }, 'you cannot');
ok('IMPERATOR changes ann\'s level to 90', imp, 'level', { service: s1, to: ann.address, level: 90 });

console.log('One address — one rank; the rank sits on the address');
const s2 = ok('gus applies', gus, 'apply', { name: 'Game', url: 'https://game.example', about: '' }).id;
no('bob (already CURATOR in Disk) — head of Game', imp, 'approve', { service: s2, head: bob.address, rank: 4, level: null }, 'one address, one rank');
ok('gus — TRIBUNUS in Game', imp, 'approve', { service: s2, head: gus.address, rank: 4, level: null });
no('IMPERATOR holds no posts', imp, 'grant', { service: s1, to: imp.address, rank: 5, level: null }, 'holds no post');
nickOf.delete(bob.address);
eq('bob sold the nick — the rank stayed', rankOf(bob), 5);
no('no new rank without a nick', ann, 'grant', { service: s1, to: nonick.address, rank: 5, level: null }, 'no nick');
nickOf.set(bob.address, 'bob2');

console.log('Revoke, leave, head');
no('dan revokes ann', dan, 'revoke', { service: s1, to: ann.address }, 'changes the head');
ok('dan revokes fay', dan, 'revoke', { service: s1, to: fay.address });
ok('cat gives up the rank', cat, 'leave', {});
no('ann (the head) cannot leave', ann, 'leave', {}, 'the head cannot');
no('demote the head to PRAEFECTUS while there is another PRAEFECTUS', imp, 'head', { service: s1, to: ann.address, rank: 3, level: null }, 'first take');
ok('new head — dan (CONSUL), ann loses the rank', imp, 'head', { service: s1, to: dan.address, rank: 2, level: 60 });
eq('ann has no rank', rankOf(ann), null);
eq('dan — CONSUL', rankOf(dan), 2);

console.log('Access levels');
eq('IMPERATOR — 1000', accessOf(st, imp.address, ctx), 1000);
eq('dan (CONSUL 60)', accessOf(st, dan.address, ctx), 60);
eq('ann (a nick without a rank) — 1', accessOf(st, ann.address, ctx), 1);
eq('no nick — 0', accessOf(st, nonick.address, ctx), 0);

console.log('Suspending and closing');
ok('IMPERATOR suspends Disk', imp, 'suspend', { service: s1, reason: 'review' });
no('dan gives a rank in a suspended service', dan, 'grant', { service: s1, to: ann.address, rank: 5, level: null }, 'you cannot');
eq('dan\'s level in a suspended service — as a nick (1)', accessOf(st, dan.address, ctx), 1);
ok('IMPERATOR restores', imp, 'restore', { service: s1 });
ok('IMPERATOR closes Game', imp, 'close', { service: s2, reason: 'test' });
eq('gus has no rank after closing', rankOf(gus), null);
const s3 = ok('ann applies again', ann, 'apply', { name: 'Shop', url: 'https://shop.example', about: '' }).id;
ok('IMPERATOR rejects', imp, 'reject', { service: s3, reason: 'not now' });
eq('status rejected', st.services.get(s3).status, 'rejected');

console.log('Signature, work, time');
{
  const o = op(ann, 'leave', {});
  const forged = { ...o, a: { x: 1 } };
  no('extra fields', ann, 'leave', { x: 1 }, 'fields');
  try { checkRankOp({ ...o, from: bob.address.padEnd(o.from.length, '0') }, WORK); fail++; console.log('  ✗ someone else\'s key'); } catch { pass++; console.log('  ✓ someone else\'s key — rejected'); }
  try { checkRankOp(forged, WORK); fail++; console.log('  ✗ changed after signing'); } catch { pass++; console.log('  ✓ changed after signing — rejected'); }
  const old = makeRankOp(imp, { net: NET, op: 'suspend', a: { service: s1, reason: '' }, time: t - RANK_TTL - 5000 }, WORK);
  t += 1000;
  try { applyRank(old, t, copyRanks(st), ctx); fail++; console.log('  ✗ old action'); } catch (e) { pass++; console.log(`  ✓ old action — ${e.message}`); }
}

console.log(`\n${fail ? '✗' : '✓'} ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
