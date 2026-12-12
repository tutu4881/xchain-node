// xchain · the consensus lock survives a restart: node test/consensus-lock.test.mjs
//   Audit 2026-12: a validator that gave a final vote is locked on that content for the rest of the height. The lock
//   used to live only in memory, so a restart (an automatic update, a crash) forgot it. Now it goes into the vote
//   journal before the final vote, and a restarted validator comes back locked on the same content.
import { mkdtempSync, rmSync, writeFileSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { Keypair } from '../src/crypto.mjs';
import { makeSeal, sealKey, makeVote, proposerFor } from '../src/seal.mjs';
import { SignJournal, Consensus } from '../src/consensus.mjs';

let pass = 0, fail = 0;
const yes = (name, cond, extra = '') => { if (cond) { pass++; console.log(`  ✓ ${name}`); } else { fail++; console.log(`  ✗ ${name}${extra ? ': ' + extra : ''}`); } };
const dir = mkdtempSync(join(tmpdir(), 'xlock-'));
const kp = new Keypair('v1');
const net = 'a'.repeat(96);
const sealAt = (h, r, time) => makeSeal(kp, { net, h, prev: 'b'.repeat(96), r, xs: [], next: null, mint: { v: kp.pub, outs: [], fee: 0, rec: 0 }, time });

console.log('journal');
{
  const f = join(dir, 'j1.json');
  const j = new SignJournal(f);
  const s = sealAt(5, 2, 1000);
  yes('a vote is claimed', j.claim(5, 2, 'pre', sealKey(s)));
  j.setLock(5, 2, sealKey(s), s);
  const back = new SignJournal(f);
  const l = back.lockAt(5);
  yes('after a restart the lock reads back: same round and key', l && l.r === 2 && l.key === sealKey(s));
  yes('…with the whole seal, so it can be proposed again', l && sealKey(l.seal) === sealKey(s));
  yes('no lock at another height', back.lockAt(6) === null);
  yes('votes still read back too (no other content at the same place)', back.claim(5, 2, 'pre', sealKey(s)) && !back.claim(5, 2, 'pre', 'c'.repeat(96)));
  back.claim(60, 0, 'pre', 'd'.repeat(96));
  yes('old heights are pruned, the lock with them', back.lockAt(5) === null);
}
{
  const f = join(dir, 'old.json');
  writeFileSync(f, JSON.stringify([['7|0|pre', 'e'.repeat(96)]]));
  const j = new SignJournal(f);
  yes('a journal from before this change (no locks) still loads', j.lockAt(7) === null && !j.claim(7, 0, 'pre', 'f'.repeat(96)));
}

console.log('a damaged journal (audit M-1)');
{
  const f = join(dir, 'bad.json');
  writeFileSync(f, '[["5|0|pre", "aaa"');
  const j = new SignJournal(f);
  yes('it is noticed', j.damaged === true);
  yes('a copy is kept for people to look at', readdirSync(dir).some((n) => n.startsWith('bad.json.damaged-')));
  yes('nothing is signed at the height we are at', !j.claim(9, 0, 'pre', 'a'.repeat(96)) && !j.claim(9, 3, 'com', 'a'.repeat(96)));
  yes('…nor at an older one', !j.claim(8, 0, 'pre', 'a'.repeat(96)));
  yes('the next height signs at once', j.claim(10, 0, 'pre', 'a'.repeat(96)));
  j.since -= 121_000;
  yes('after the pause the height we were at signs again', j.claim(9, 7, 'pre', 'b'.repeat(96)));
  yes('the journal file is whole again after a write', (() => { try { JSON.parse(readFileSync(f, 'utf8')); return true; } catch { return false; } })());
}

console.log('consensus');
const nodeAt = (h) => ({ seals: Array.from({ length: h - 1 }, () => ({})), on() {}, log() {} });
{
  const f = join(dir, 'j2.json');
  const s = sealAt(3, 1, 2000);
  new SignJournal(f).setLock(3, 1, sealKey(s), s);
  const c = new Consensus(nodeAt(3), { key: kp, journal: f });
  yes('a validator restarted at the same height comes back locked', c.lock?.key === sealKey(s) && c.lock?.r === 1, JSON.stringify(c.lock));
  yes('…and knows the locked seal', c.proposals.get(sealKey(s)) && sealKey(c.proposals.get(sealKey(s))) === sealKey(s));
  const c2 = new Consensus(nodeAt(4), { key: kp, journal: f });
  yes('at the next height there is no lock', c2.lock === null);
}
{
  const f = join(dir, 'j3.json');
  const s = sealAt(3, 1, 2000);
  new SignJournal(f).setLock(3, 1, sealKey(sealAt(3, 1, 2001)), s);
  yes('a lock whose key does not match its seal is not restored', new Consensus(nodeAt(3), { key: kp, journal: f }).lock === null);
}
{
  const c = new Consensus(nodeAt(3), { key: kp, journal: null });
  yes('without a journal file (tests, observers) there is simply no lock', c.lock === null);
}

console.log('one validator flooding far rounds (audit C-1)');
{
  const bad = new Keypair('byz'), good = new Keypair('honest');
  const set = [{ pub: bad.pub, weight: 1 }, { pub: good.pub, weight: 10 }];
  let sent = 0, struck = 0;
  const node = {
    net, seals: [{}, {}], on() {}, log() {}, validatorsFor: () => set, validatorName: (p) => (p === bad.pub ? 'byz' : 'honest'),
    lastSealId: () => 'b'.repeat(96), receive() {}, checkSealContent: () => ({ error: 'test' }), votePolicy: () => null,
    p2p: { broadcast() { sent++; }, send() {}, strike() { struck++; } },
  };
  const c = new Consensus(node, { key: null, journal: null });
  for (let r = 1000; r < 1100; r++) c.injectVote(makeVote(bad, { net, h: 3, r, kind: 'pre', key: 'c'.repeat(96) }));
  const kept = [...c.votes.values()].reduce((n, byKey) => n + [...byKey.values()].filter((m) => m.has(bad.pub)).length, 0);
  yes('votes for far rounds from one validator are capped', kept === 16, `kept ${kept}`);
  yes('…and only those are passed on to peers', sent === 16, `sent ${sent}`);
  yes('…and they do not move the node (1/11 of stake)', c.cur.r === 0);
  c.injectVote(makeVote(bad, { net, h: 3, r: 1, kind: 'pre', key: 'c'.repeat(96) }));
  yes('a vote for the next round is still taken from the same validator', c.votes.get('1|pre')?.get('c'.repeat(96))?.has(bad.pub) === true);
  c.injectVote(makeVote(good, { net, h: 3, r: 700, kind: 'pre', key: 'd'.repeat(96) }));
  yes('a validator with > 1/3 of stake far ahead still pulls the node to its round', c.cur.r === 700, `round ${c.cur.r}`);
  const mine = (r) => proposerFor(set, 3, r) === bad.pub;
  const rounds = []; for (let r = 702; rounds.length < 40; r++) if (mine(r)) rounds.push(r);
  for (const r of rounds) {
    const seal = makeSeal(bad, { net, h: 3, prev: 'b'.repeat(96), r, xs: [], next: null, mint: { v: bad.pub, outs: [], fee: 0, rec: 0 }, time: 5000 + r });
    node.p2p.broadcast = () => {};
    c.injectProposal(seal);
  }
  const props = [...c.proposals.values()].filter((p) => p.proposer === bad.pub).length;
  yes('far-round proposals from one validator are capped', props === 16, `kept ${props}`);
}

rmSync(dir, { recursive: true, force: true });
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
