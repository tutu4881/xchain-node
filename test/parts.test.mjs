// «2 of 3» backup parts: every pair (and all three) gives back the same code, and a part is never read as another number.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as C from '../sdk/xcrypto.mjs';
import { Account } from '../sdk/xchain.mjs';

const text = (p) => p.words.join(' ');
const fitsOf = (t) => [1, 2, 3].filter((n) => { try { C.fromWords(t, `xchain/share/v1|${n}|`); return true; } catch { return false; } });

test('new parts: each fits only its own number, and every pair and all three restore the code', () => {
  for (let k = 0; k < 1500; k++) {
    const e = C.randomBytes(32);
    const p = C.splitSecret(e);
    for (const x of p) assert.deepEqual(fitsOf(text(x)), [x.n]);
    for (const [a, b] of [[0, 1], [0, 2], [1, 2], [2, 0], [2, 1], [1, 0]]) assert.deepEqual(C.combineParts([text(p[a]), text(p[b])]), e);
    assert.deepEqual(C.combineParts(p.map(text)), e);
  }
});

test('old parts that fit two numbers: two parts ask for the third, which settles it', async () => {
  // make parts the old way (no check) until one of them also fits another number
  const gmulOld = (a, b) => { let r = 0; while (b) { if (b & 1) r ^= a; a = (a << 1) ^ (a & 0x80 ? 0x11b : 0); a &= 255; b >>= 1; } return r; };
  let e, p, bad;
  for (let k = 0; k < 20000 && !bad; k++) {
    e = C.randomBytes(32);
    const a = C.randomBytes(32);
    p = [1, 2, 3].map((x) => ({ n: x, words: C.toWords(e.map((s, i) => s ^ gmulOld(a[i], x)), `xchain/share/v1|${x}|`) }));
    bad = p.find((x) => fitsOf(text(x)).length > 1);
  }
  assert.ok(bad, 'found an old-style part that fits two numbers');
  const other = p.find((x) => x !== bad);
  let err;
  try { C.combineParts([text(bad), text(other)]); } catch (x) { err = x; }
  if (err) {
    assert.ok(err.candidates.some((c) => Buffer.from(c).equals(Buffer.from(e))), 'the real code is one of the candidates');
    const a = await Account.fromParts([text(bad), text(other)]).catch((x) => x);
    assert.equal(a.code, 'AMBIGUOUS_PARTS');
    assert.equal(a.addresses.length, err.candidates.length);
  } else assert.deepEqual(C.combineParts([text(bad), text(other)]), e); // the wrong reading gave no valid pair
  assert.deepEqual(C.combineParts(p.map(text)), e, 'all three parts settle it');
  const real = await Account.fromParts(p.map(text));
  assert.equal(real.address, (await Account.fromParts([text(p[0]), text(p[1]), text(p[2])])).address);
});
