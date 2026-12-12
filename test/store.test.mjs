// xchain · journals after a crash: node test/store.test.mjs
//   Audit 2026-12: a write cut off by a crash leaves a last line without "\n". The next append used to glue onto it,
//   which made a damaged line in the middle of the journal (every later start stopped loading there).
import { writeFileSync, readFileSync, mkdtempSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { Store } from '../src/store.mjs';

let pass = 0, fail = 0;
const yes = (name, cond, extra = '') => { if (cond) { pass++; console.log(`  ✓ ${name}`); } else { fail++; console.log(`  ✗ ${name}${extra ? ': ' + extra : ''}`); } };
const dir = mkdtempSync(join(tmpdir(), 'xstore-'));
const whole = (p) => readFileSync(p, 'utf8').split('\n').filter(Boolean).every((l) => { try { JSON.parse(l); return true; } catch { return false; } });

{
  const st = new Store(join(dir, 'node1.json'));
  writeFileSync(st.poolPath, '{"o":{"z":"a"},"s":1}\n{"o":{"z":"b"},"s":2}\n{"o":{"z":"c"},"s');
  st.appendPool({ z: 'd' }, 4);
  const lines = readFileSync(st.poolPath, 'utf8').split('\n').filter(Boolean);
  yes('an unfinished last line is cut off before the next append', lines.length === 3 && whole(st.poolPath), JSON.stringify(lines));
  st.close();
}
{
  const st = new Store(join(dir, 'node2.json'));
  writeFileSync(st.poolPath, '{"o":{"z":"a"},"s":1}\n');
  st.appendPool({ z: 'b' }, 2);
  yes('a whole journal is left as it is', readFileSync(st.poolPath, 'utf8').split('\n').filter(Boolean).length === 2);
  st.close();
}
{
  const st = new Store(join(dir, 'node3.json'));
  writeFileSync(st.poolPath, '{"o":{"z"');
  st.appendPool({ z: 'x' }, 1);
  yes('a journal that holds only an unfinished line starts clean', readFileSync(st.poolPath, 'utf8') === '{"o":{"z":"x"},"s":1}\n');
  st.close();
}

rmSync(dir, { recursive: true, force: true });
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
