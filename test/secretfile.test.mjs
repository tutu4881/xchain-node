// Key files: owner only, written whole, no leftovers.
import { mkdtempSync, readFileSync, writeFileSync, statSync, readdirSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { writeSecret } from '../src/secretfile.mjs';
import { Keystore, newEntropy } from '../src/keystore.mjs';

let passed = 0, failed = 0;
const check = (name, ok, more = '') => { console.log(`${ok ? '  ✓' : '  ✗'} ${name}${ok ? '' : `  ${more}`}`); ok ? passed++ : failed++; };
const dir = mkdtempSync(join(tmpdir(), 'xchain-secret-'));
const f = join(dir, 'k.json');
writeSecret(f, 'one'); check('a new file', readFileSync(f, 'utf8') === 'one');
writeSecret(f, 'two'); check('an existing one is replaced', readFileSync(f, 'utf8') === 'two');
writeFileSync(`${f}.${process.pid}.new`, 'half a k'); writeSecret(f, 'three'); check('a leftover of a power cut is no obstacle', readFileSync(f, 'utf8') === 'three');
check('nothing is left next to it', readdirSync(dir).length === 1, readdirSync(dir).join(' '));
if (process.platform !== 'win32') check('only the owner can read it', (statSync(f).mode & 0o077) === 0, (statSync(f).mode & 0o777).toString(8));
mkdirSync(join(dir, 'd.json'));
let threw = false; try { writeSecret(join(dir, 'd.json'), 'x'); } catch { threw = true; }
check('a failed write says so and leaves nothing', threw && readdirSync(dir).length === 2, readdirSync(dir).join(' '));

const ks = new Keystore(join(dir, 'ks'));
const { address } = ks.create('me', newEntropy(), 'a long password');
check('the keystore still opens its wallets', ks.unlock('me', 'a long password').kp.address === address && readdirSync(join(dir, 'ks')).join() === 'me.json');
console.log(`\nsecret files: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
