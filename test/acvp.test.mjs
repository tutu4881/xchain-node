// Our own browser code for the post-quantum algorithms against the official NIST test vectors (ACVP):
// ML-DSA-87 of sdk/xcrypto.mjs (signatures) and ML-KEM-1024 of sdk/mlkem.mjs (key exchange of the messenger).
//   node test/acvp.test.mjs
// Vectors: test/vectors/acvp-ml-dsa-87.json — the ML-DSA-87 groups of NIST's ACVP-Server
// (gen-val/json-files/ML-DSA-{keyGen,sigGen,sigVer}-FIPS204/internalProjection.json). Pre-hash groups (HashML-DSA)
// are left out: xchain never uses pre-hash. Everything else is checked byte for byte:
//   keyGen  seed ξ → public key and secret key
//   sigGen  pure interface with a context · internal interface · external μ; deterministic and hedged (given rnd)
//   sigVer  accepts the good signatures and refuses every broken one (modified signature, message, key, hint…)
// test/vectors/acvp-ml-kem-1024.json — the ML-KEM-1024 groups (ML-KEM-{keyGen,encapDecap}-FIPS203):
//   keyGen (d, z) → ek, dk · encapsulation (ek, m) → c, K · decapsulation incl. implicit rejection · both key checks
import { readFileSync } from 'node:fs';
import * as W from '../sdk/xcrypto.mjs';
import * as KEM from '../sdk/mlkem.mjs';

const V = JSON.parse(readFileSync(new URL('./vectors/acvp-ml-dsa-87.json', import.meta.url), 'utf8'));
const hex = (h) => W.fromHex(h.toLowerCase());
const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
const ZERO = new Uint8Array(32);
let ok = 0, fail = 0;
const check = (name, good) => { if (good) ok++; else { fail++; console.log(`  ✗ ${name}`); } };

for (const g of V.keyGen.testGroups) for (const t of g.tests) {
  const { pk, sk } = W.mldsaKeygen(hex(t.seed));
  check(`keyGen tc ${t.tcId} pk`, same(pk, hex(t.pk)));
  check(`keyGen tc ${t.tcId} sk`, same(sk.bytes, hex(t.sk)));
}
console.log(`keyGen  ${V.keyGen.testGroups.reduce((n, g) => n + g.tests.length, 0)} cases`);

// μ for each interface (FIPS 204: Algorithm 2 for external/pure, Algorithm 7 line 6 for internal)
const muOf = (g, t, pk) => {
  if (g.externalMu) return hex(t.mu);
  const tr = W.shake256(pk, 64);
  if (g.signatureInterface === 'internal') return W.shake256(W.concat(tr, hex(t.message)), 64);
  const ctx = hex(t.context ?? '');
  return W.shake256(W.concat(tr, Uint8Array.of(0, ctx.length), ctx, hex(t.message)), 64);
};

let n = 0;
for (const g of V.sigGen.testGroups) for (const t of g.tests) {
  const sk = W.mldsaSkDecode(hex(t.sk));
  const rnd = g.deterministic ? ZERO : hex(t.rnd);
  const sig = g.signatureInterface === 'external' && !g.externalMu
    ? W.mldsaSign(sk, hex(t.message), rnd, hex(t.context ?? ''))
    : W.mldsaSignMu(sk, muOf(g, t, hex(t.pk)), rnd);
  check(`sigGen tg ${g.tgId} tc ${t.tcId}`, same(sig, hex(t.signature)));
  n++;
}
console.log(`sigGen  ${n} cases`);

n = 0;
let refused = 0;
for (const g of V.sigVer.testGroups) for (const t of g.tests) {
  const pk = hex(t.pk), sig = hex(t.signature);
  const got = g.signatureInterface === 'external' && !g.externalMu
    ? W.mldsaVerify(pk, hex(t.message), sig, hex(t.context ?? ''))
    : W.mldsaVerifyMu(pk, muOf(g, t, pk), sig);
  check(`sigVer tg ${g.tgId} tc ${t.tcId} (${t.reason})`, got === t.testPassed);
  if (!t.testPassed) refused++;
  n++;
}
console.log(`sigVer  ${n} cases (${refused} broken ones must be refused)`);

// ── ML-KEM-1024 ──
const VK = JSON.parse(readFileSync(new URL('./vectors/acvp-ml-kem-1024.json', import.meta.url), 'utf8'));
n = 0;
for (const g of VK.keyGen.testGroups) for (const t of g.tests) {
  const { ek, dk } = KEM.mlkemKeygen(W.concat(hex(t.d), hex(t.z)));
  check(`ML-KEM keyGen tc ${t.tcId}`, same(ek, hex(t.ek)) && same(dk, hex(t.dk)));
  n++;
}
console.log(`ML-KEM keyGen  ${n} cases`);
const counts = {};
for (const g of VK.encapDecap.testGroups) for (const t of g.tests) {
  let good;
  if (g.function === 'encapsulation') {
    const { key, ct } = KEM.mlkemEncaps(hex(t.ek), hex(t.m));
    good = same(ct, hex(t.c)) && same(key, hex(t.k));
  } else if (g.function === 'decapsulation') good = same(KEM.mlkemDecaps(hex(t.dk), hex(t.c)), hex(t.k)); // a changed c → the implicit-rejection key
  else if (g.function === 'encapsulationKeyCheck') good = KEM.mlkemCheckEk(hex(t.ek)) === t.testPassed;
  else if (g.function === 'decapsulationKeyCheck') good = KEM.mlkemCheckDk(hex(t.dk)) === t.testPassed;
  else continue;
  check(`ML-KEM ${g.function} tc ${t.tcId}${t.reason ? ` (${t.reason})` : ''}`, good);
  counts[g.function] = (counts[g.function] ?? 0) + 1;
}
console.log(`ML-KEM ${Object.entries(counts).map(([k, v]) => `${k} ${v}`).join(' · ')} cases`);

console.log(`\n${ok} ✓ / ${fail} ✗   NIST ACVP vsId: ML-DSA ${V.keyGen.vsId}/${V.sigGen.vsId}/${V.sigVer.vsId} · ML-KEM ${VK.keyGen.vsId}/${VK.encapDecap.vsId}`);
process.exit(fail ? 1 : 0);
