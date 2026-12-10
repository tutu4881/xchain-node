// sdk/mlkem.mjs against Node's own ML-KEM-1024: node sdk/mlkem.test.mjs
import { generateKeyPairSync, encapsulate, decapsulate, createPublicKey, createPrivateKey } from 'node:crypto';
import { mlkemKeygen, mlkemEncaps, mlkemDecaps, mlkemCheckEk, sha3_256, sha3_512, MLKEM_EK, MLKEM_CT } from './mlkem.mjs';

let pass = 0, fail = 0;
const yes = (name, cond, extra = '') => { if (cond) { pass++; console.log(`  ✓ ${name}`); } else { fail++; console.log(`  ✗ ${name}${extra ? ': ' + extra : ''}`); } };
const hex = (b) => Buffer.from(b).toString('hex');
const eq = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

console.log('SHA-3');
yes('SHA3-256("abc")', hex(sha3_256(new TextEncoder().encode('abc'))) === '3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532');
yes('SHA3-512("")', hex(sha3_512(new Uint8Array(0))).startsWith('a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6'));

// Node keeps ML-KEM private keys as the 64-byte seed: the same seed must give the same encapsulation key.
const spkiPrefix = (k) => { const der = k.export({ type: 'spki', format: 'der' }); return { der, prefix: der.subarray(0, der.length - MLKEM_EK) }; };
console.log('Keys from the same seed as Node');
for (let i = 0; i < 3; i++) {
  const { publicKey, privateKey } = generateKeyPairSync('ml-kem-1024');
  const p8 = privateKey.export({ type: 'pkcs8', format: 'der' });
  // PKCS#8 of ML-KEM keeps SEQUENCE { seed OCTET STRING (64), expanded key OCTET STRING }: the seed is «04 40 …»
  const at = p8.indexOf(Buffer.from([0x04, 0x40]), 16);
  const seed = at >= 0 ? new Uint8Array(p8.subarray(at + 2, at + 66)) : null;
  const nodeEk = spkiPrefix(publicKey).der.subarray(-MLKEM_EK);
  if (!seed) { yes('Node exports the seed', false, p8.toString('hex').slice(0, 80)); break; }
  const mine = mlkemKeygen(seed);
  yes(`#${i + 1} the same encapsulation key`, eq(mine.ek, nodeEk));
  // ours → Node
  const { key, ct } = mlkemEncaps(mine.ek);
  yes(`#${i + 1} our encapsulation, Node decapsulates: same secret`, eq(decapsulate(privateKey, Buffer.from(ct)), key));
  // Node → ours
  const n = encapsulate(publicKey);
  yes(`#${i + 1} Node encapsulates, we decapsulate: same secret`, eq(mlkemDecaps(mine.dk, new Uint8Array(n.ciphertext)), n.sharedKey));
  // a changed ciphertext gives a different key (implicit rejection), equal to Node's
  const bad = new Uint8Array(n.ciphertext); bad[5] ^= 1;
  yes(`#${i + 1} a changed ciphertext: the same rejection key as Node`, eq(mlkemDecaps(mine.dk, bad), decapsulate(privateKey, Buffer.from(bad))) && !eq(mlkemDecaps(mine.dk, bad), n.sharedKey));
}

console.log('Our own keys, Node encapsulates to them');
{
  const mine = mlkemKeygen();
  const { prefix } = spkiPrefix(generateKeyPairSync('ml-kem-1024').publicKey);
  const pub = createPublicKey({ key: Buffer.concat([prefix, Buffer.from(mine.ek)]), format: 'der', type: 'spki' });
  const n = encapsulate(pub);
  yes('Node accepts our key and we read its secret', eq(mlkemDecaps(mine.dk, new Uint8Array(n.ciphertext)), n.sharedKey));
  yes('sizes: ek 1568, ct 1568', mine.ek.length === MLKEM_EK && n.ciphertext.length === MLKEM_CT);
  const broken = Uint8Array.from(mine.ek); broken[0] = 0xff; broken[1] |= 0x0f; // a coefficient ≥ q
  yes('the encapsulation key check refuses a coefficient ≥ q', !mlkemCheckEk(broken) && mlkemCheckEk(mine.ek));
}

console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}✓ ${pass} passed, ${fail} failed\x1b[0m`);
process.exit(fail ? 1 : 0);
