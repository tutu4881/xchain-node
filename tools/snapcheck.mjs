// Check of checkpoints and journal compression on real node data.
//
//   XCHAIN_DATA=<folder with net.json and nodeK.*> node tools/snapcheck.mjs [k] [--prune N]
//
// WARNING: rewrites the seal journal in this folder (compresses it). Run it on a COPY of the data.
// 1) full replay of history from genesis (no checkpoint) → state fingerprint, time, journal size
// 2) writing a checkpoint
// 3) start from the checkpoint → the fingerprint must match, time
// 4) another full replay of the already compressed journal → the same fingerprint
// 5) --prune N: a non-archive node (votes of only the last N seals and epoch changes) → size and the same fingerprint

import { statSync } from 'node:fs';
import { join } from 'node:path';
import { XNode } from '../src/xnode.mjs';
import { DATA, loadConfig } from '../src/common.mjs';
import { sealKey } from '../src/seal.mjs';

const k = Number(process.argv[2]) || 1;
const pi = process.argv.indexOf('--prune');
const prune = pi > 0 ? Number(process.argv[pi + 1]) : null;
const file = join(DATA, `node${k}.json`);
const seals = file.replace(/\.json$/, '.seals.jsonl');
const mb = () => (statSync(seals).size / 1048576).toFixed(1) + ' MB';

function load(opts) {
  const t0 = Date.now();
  const node = new XNode({ id: `check${k}`, port: 0, config: loadConfig(), file, ...opts });
  const ms = Date.now() - t0;
  const r = { node, ms, h: node.seals.length, digest: node.stateDigest(), summary: node.loadSummary, warning: node.loadWarning };
  return r;
}
const close = (r) => r.node.store.close();
let fail = 0;
const ok = (cond, msg) => { console.log(`${cond ? '✓' : '✗'} ${msg}`); if (!cond) fail++; };

console.log(`journal: ${mb()}`);
const a = load({ snapshots: false });
console.log(`1) full replay: ${a.h} seals in ${(a.ms / 1000).toFixed(1)} s · ${a.summary}${a.warning ? ' · ' + a.warning : ''}`);
console.log(`   fingerprint ${a.digest.slice(0, 16)} · journal now ${mb()}`);
const w = a.node.snapshotNow();
ok(w && w.h === a.h, `2) checkpoint written at #${w?.h} (${Math.round((w?.bytes ?? 0) / 1024)} KB)`);
close(a);
const b = load({});
ok(b.digest === a.digest && b.h === a.h, `3) start from the checkpoint in ${(b.ms / 1000).toFixed(2)} s, the same state (${b.digest.slice(0, 16)}) · ${b.summary}`);
ok(!b.warning, `   no warnings${b.warning ? ': ' + b.warning : ''}`);
// seal votes are read from disk (compressed format) and match the seal
const last = b.node.sealEntry(b.h - 1), mid = b.node.sealEntry(Math.floor(b.h / 2));
ok(last.votes?.length > 0 && mid.votes?.length > 0 && mid.votes[0].seal === sealKey(mid.seal) && last.votes[0].seal === sealKey(last.seal), '   votes of an old and a new seal are read from disk');
close(b);
const c = load({ snapshots: false });
ok(c.digest === a.digest, `4) full replay of the compressed journal: the same state, ${(c.ms / 1000).toFixed(1)} s`);
close(c);
if (prune) {
  const d = load({ keepVotes: prune });
  ok(d.digest === a.digest, `5) non-archive (votes of the last ${prune}): the same state · journal ${mb()} · votesFrom #${d.node.votesFrom()}`);
  const old = d.node.sealEntry(1);
  ok(old.votes === null || old.seal.next !== null, '   the old seal has no votes any more (except epoch changes)');
  const epochs = d.node.seals.map((e, i) => (e.seal.next ? i : -1)).filter((i) => i >= 0);
  ok(epochs.every((i) => d.node.sealEntry(i).votes?.length > 0), `   epoch-change seals (${epochs.length}) kept their votes`);
  close(d);
}
console.log(fail ? `\n✗ errors: ${fail}` : '\n✓ everything matches');
process.exit(fail ? 1 : 0);
