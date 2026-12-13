// xchain · what a guardian signs is what the guardian sees: node test/guard-sign.test.mjs
//   Audit 2026-12: a request for a second signature or a recovery comes as a line from somebody else. Its z must be the
//   hash of what it says. Before, a line could show one account and carry the z of another request: the guardian's
//   signature then fitted the other one.
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Keypair } from '../src/crypto.mjs';
import { buildX } from '../src/lattice.mjs';
import { makeGuard, makeRecover, addRecoverSig, toText } from '../src/guard.mjs';
import * as C from '../sdk/xcrypto.mjs';
import { XChain } from '../sdk/xchain.mjs';

let pass = 0, fail = 0;
const yes = (name, cond, extra = '') => { if (cond) { pass++; console.log(`  ✓ ${name}`); } else { fail++; console.log(`  ✗ ${name}${extra !== '' ? ': ' + extra : ''}`); } };
const threw = async (f) => { try { await f(); return null; } catch (e) { return e.message; } };
const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const kp = (n) => new Keypair(n, Buffer.alloc(32, n.length + n.charCodeAt(0)));
const victim = kp('victim'), thief = kp('thief'), guardian = kp('guardian'), friend = kp('friend');
const dir = mkdtempSync(join(tmpdir(), 'xguard-'));
const env = { ...process.env, XCHAIN_DATA: dir, XCHAIN_PASSWORD: 'correct horse battery 1' };
execFileSync(process.execPath, [join(ROOT, 'cli.mjs'), 'init', '--nodes', '1', '--validators', '1', '--work', '4'], { env, cwd: ROOT, stdio: 'ignore' });
const NET = JSON.parse(readFileSync(join(dir, 'net.json'), 'utf8')).genesis.z;
const wallet = (...a) => { try { return execFileSync(process.execPath, [join(ROOT, 'wallet.mjs'), ...a], { env, cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }); } catch (e) { return String(e.stdout) + String(e.stderr); } };

console.log('recovery');
{
  const real = makeRecover({ net: NET, account: victim.address, to: thief.address }, 4);
  const shown = { ...real, account: friend.address, to: friend.address.replace(/.$/, (c) => (c === '0' ? '1' : '0')) }; // harmless to look at, the z of the theft
  yes('a forged request gets no signature', /does not match/.test(await threw(() => addRecoverSig(shown, guardian)) ?? ''));
  yes('…nor from the SDK', /does not match/.test(await threw(() => C.addRecoverSig(shown, guardian)) ?? ''));
  yes('an honest one does', addRecoverSig(real, guardian).sigs.length === 1);
  const sdkKey = { pub: guardian.pub, sign: async (z) => guardian.sign(z) };
  yes('…and from the SDK too', (await C.addRecoverSig(real, sdkKey)).sigs.length === 1);
  const out = wallet('recover', 'sign', 'nobody', toText(real));
  yes('the console wallet says whose account moves and where, before the password', out.includes(victim.address) && out.includes(thief.address) && /EVERYTHING/.test(out), out.slice(0, 300));
}

console.log('second signature of a transfer');
{
  const acc = { net: NET, work: 4, head: { seq: 0, id: null }, unspent: [{ parent: NET, ranges: [[1, 1000]] }] };
  const big = buildX(victim, acc, thief.address, [[1, 1000]]);
  const small = buildX(victim, acc, friend.address, [[1, 1]]);
  const forged = { ...small, z: big.z, u: big.u, i: big.i };
  const out = wallet('cosign', 'nobody', toText(forged));
  yes('the console wallet refuses a forged line', /does not match|invalid|z /.test(out) && !/asks to send/.test(out), out.slice(0, 300));
  const good = wallet('cosign', 'nobody', toText(small));
  yes('…and shows an honest one with the full address', /asks to send/.test(good) && good.includes(friend.address), good.slice(0, 300));
  const other = wallet('cosign', 'nobody', toText(buildX(victim, { ...acc, net: 'b'.repeat(96) }, friend.address, [[1, 1]])));
  yes('…and refuses another network', /another network/.test(other), other.slice(0, 300));
  const x = Object.create(XChain.prototype);
  x.info = async () => ({ net: NET });
  const account = { _keypair: () => ({ pub: guardian.pub, sign: async (z) => guardian.sign(z) }) };
  yes('the SDK refuses a forged transfer', /does not match/.test(await threw(() => x.cosignX(account, forged)) ?? ''));
  yes('…and signs an honest one', (await x.cosignX(account, small)).co?.by === guardian.pub);
}

console.log('second signature of a protection change');
{
  const real = makeGuard(victim, { net: NET, n: 2, guardians: [thief.address], threshold: 1 }, 4);
  const shown = { ...real, guardians: [friend.address] };
  const out = wallet('cosign', 'nobody', toText(shown));
  yes('a forged change is refused', /does not match/.test(out) && !/wants to change/.test(out), out.slice(0, 300));
  yes('an honest one is shown', /wants to change protection/.test(wallet('cosign', 'nobody', toText(real))));
}

rmSync(dir, { recursive: true, force: true });
console.log(`\n${fail ? '✗' : '✓'} ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
