// The mainnet start: the first seal (by number) at or after the moment; the same answer however it is asked.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mainnetMarker, MAINNET_AT } from '../src/mainnet.mjs';
import { sealKey } from '../src/seal.mjs';

const seal = (h, time) => ({ seal: { net: 'n', h, prev: 'p' + (h - 1), time, xs: [], next: null, mint: { v: 1, outs: [], fee: 0, rec: [] } } });
const T = Date.UTC(2027, 0, 1);

test('the moment is 1 January 2027, 00:00 UTC', () => {
  assert.equal(new Date(MAINNET_AT).toISOString(), '2027-01-01T00:00:00.000Z');
});

test('none before the moment; then the first seal at or after it, and it never moves', () => {
  const seals = [seal(1, T - 120_000), seal(2, T - 60_000), seal(3, T - 1)];
  const find = mainnetMarker(T);
  assert.equal(find(seals).seal, null);
  seals.push(seal(4, T + 7_000), seal(5, T + 67_000));
  const a = find(seals);
  assert.deepEqual(a.seal, { h: 4, time: T + 7_000, key: sealKey(seals[3].seal) });
  seals.push(seal(6, T + 127_000));
  assert.deepEqual(find(seals), a, 'later seals do not move it');
  assert.deepEqual(mainnetMarker(T)(seals), a, 'a fresh node reading all seals at once finds the same seal');
});

test('a seal exactly at the moment counts', () => {
  assert.equal(mainnetMarker(T)([seal(1, T - 1), seal(2, T)]).seal.h, 2);
});

test('first by number, even if a later seal has an earlier time', () => {
  assert.equal(mainnetMarker(T)([seal(1, T - 5), seal(2, T + 3), seal(3, T + 1)]).seal.h, 2);
});

test('a rebuilt seal list is read again', () => {
  const find = mainnetMarker(T);
  const first = [seal(1, T - 5), seal(2, T + 3)];
  assert.equal(find(first).seal.h, 2);
  const rebuilt = [seal(1, T - 5), seal(2, T + 3)];
  assert.deepEqual(find(rebuilt).seal, { h: 2, time: T + 3, key: sealKey(rebuilt[1].seal) });
  assert.equal(find([seal(1, T - 5)]).seal, null, 'a shorter list (resync) forgets the old hit');
});
