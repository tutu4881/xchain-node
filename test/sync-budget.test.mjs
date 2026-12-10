// xchain · what a node spends on serving history: node test/sync-budget.test.mjs
//   per-peer hourly budget, daily budget, the doubling pause for a peer stuck on the same seals
import { Consensus } from '../src/consensus.mjs';

let pass = 0, fail = 0;
const yes = (name, cond, extra = '') => { if (cond) { pass++; console.log(`  ✓ ${name}`); } else { fail++; console.log(`  ✗ ${name}${extra ? ': ' + extra : ''}`); } };

// A fake node with 15000 seals of ~20 KB each (about what a real seal with its votes weighs).
const BIG = 'v'.repeat(20_000);
const sent = new Map();
const logs = [];
const node = {
  seals: { length: 15000 },
  sealEntry: (i) => ({ seal: { h: i + 1 }, votes: [BIG] }),
  p2p: { send: (peer, m) => sent.set(peer, (sent.get(peer) ?? 0) + 1), strike: () => {} },
  log: (m) => logs.push(m),
};
const c = Object.create(Consensus.prototype);
Object.assign(c, { node, lastSealGet: new WeakMap(), sealGetFrom: new WeakMap(), syncSent: new WeakMap(), syncDay: { since: Date.now(), bytes: 0, warned: false } });

let clock = Date.now();
const realNow = Date.now;
Date.now = () => clock;
const ask = (peer, from) => { clock += 1100; c.handle(peer, { t: 'SEALGET', from }); };

console.log('Syncing peer');
const a = { id: 'a' };
for (let from = 1; from <= 15000; from += 100) ask(a, from);
const perPeerSeals = Math.floor((200 * 1048576) / 20_050);
yes(`a syncing peer gets history until its hourly budget (${sent.get(a)} seals ≈ ${Math.round(sent.get(a) * 20_050 / 1048576)} MB)`, Math.abs(sent.get(a) - perPeerSeals) <= 20, String(sent.get(a)));
const before = sent.get(a);
ask(a, before + 1);
yes('past the budget nothing more this hour', sent.get(a) === before);
clock += 3600_000;
ask(a, before + 1);
yes('the next hour it continues', sent.get(a) > before);

console.log('Stuck peer');
const b = { id: 'b' };
ask(b, 100);
const first = sent.get(b);
for (let k = 0; k < 600; k++) ask(b, 100); // ten minutes of asking the same thing every second
const after10min = sent.get(b) - first;
yes(`the same request every second for 10 min is answered only a few times (${after10min / 100} more batches)`, after10min <= 5 * 100);

console.log('Daily budget');
const day = c.syncDay.bytes;
yes('bytes are counted for the day', day > 200 * 1048576);
c.syncDay.bytes = 1500 * 1048576;
const d = { id: 'd' };
ask(d, 1);
yes('past the daily budget nobody gets history', !sent.has(d));
yes('…and the node says so once', logs.filter((l) => /budget for today/.test(l)).length === 1);
clock += 86_400_000;
ask(d, 1);
yes('the next day it serves again', sent.get(d) === 100);

Date.now = realNow;
console.log(`\n${fail ? '✗' : '✓'} ${pass} passed, ${fail} failed`);
process.exitCode = fail ? 1 : 0;
