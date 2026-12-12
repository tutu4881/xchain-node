// xchain · replacing the release key: node test/key-handover.test.mjs
//   A handover "old → new" signed by both keys moves trust to the new key everywhere a release is checked: the node
//   (src/release.mjs), the installers' verifier (tools/public/verify-release.cjs) and the rotation tool itself.
//   After it the old key signs nothing that counts; two different handovers from one key stop everything.
import { mkdtempSync, rmSync, writeFileSync, readFileSync, cpSync, mkdirSync, existsSync, readdirSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { Keypair } from '../src/crypto.mjs';
import { signManifest, checkManifest, checkHandover, signHandover, currentKey, chainFrom } from '../src/release.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
let pass = 0, fail = 0;
const yes = (name, cond, extra = '') => { if (cond) { pass++; console.log(`  ✓ ${name}`); } else { fail++; console.log(`  ✗ ${name}${extra ? ': ' + extra : ''}`); } };
const tmp = mkdtempSync(join(tmpdir(), 'xkey-'));

const A = new Keypair('first'), B = new Keypair('second'), C = new Keypair('third'), X = new Keypair('thief');
const pkg = Buffer.from('package bytes');
const body = (kind = 'xchain/release') => ({ kind, build: 1900000001, sha384: createHash('sha384').update(pkg).digest('hex'), size: pkg.length, published: Date.now(), notes: 'test' });

console.log('handovers');
const ab = signHandover(A, B), bc = signHandover(B, C), ax = signHandover(A, X);
yes('a handover signed by both keys is genuine', checkHandover(ab) === null);
yes('changed time → refused', checkHandover({ ...ab, at: ab.at + 1 }) !== null);
yes('changed new key → refused', checkHandover({ ...ab, to: C.pub }) !== null);
yes('the old key alone is not enough (no w)', checkHandover({ ...ab, w: undefined }) !== null);
{
  const h = { kind: 'xchain/key-handover', v: 1, from: A.pub, to: B.pub, at: 5 };
  const z = (await import('../src/release.mjs')).handoverZ(h);
  yes('signed by the old key twice (not by the new one) → refused', checkHandover({ ...h, u: A.sign(z), w: A.sign(z) }) !== null);
}
yes('an extra field → refused', checkHandover({ ...ab, extra: 1 }) !== null);

console.log('today\'s key');
yes('no handovers: the first key', currentKey(A.pub, []).pub === A.pub);
yes('one handover: the new key', currentKey(A.pub, [ab]).pub === B.pub);
yes('two in a row, any order: the last key', currentKey(A.pub, [bc, ab]).pub === C.pub);
yes('a handover that is not genuine is ignored', currentKey(A.pub, [{ ...ab, at: 1 }]).pub === A.pub);
yes('two different handovers from one key → no key at all', /stolen/.test(currentKey(A.pub, [ab, ax]).why ?? ''));
yes('the same handover twice is fine', currentKey(A.pub, [ab, ab]).pub === B.pub);
yes('a circle → no key', /circle/.test(currentKey(A.pub, [ab, signHandover(B, A)]).why ?? ''));
yes('chainFrom gives the path in order', JSON.stringify(chainFrom(A.pub, [bc, ab]).map((h) => h.to)) === JSON.stringify([B.pub, C.pub]));

console.log('manifests');
const m0 = signManifest(A, body(), []);
yes('before any handover: signed by the first key → accepted, no chain field', checkManifest(m0, A.pub, undefined, []) === null && !('chain' in m0));
const m1 = signManifest(B, body(), [ab]);
yes('signed by the new key, carrying the handover → accepted by a node that knows only the first key', checkManifest(m1, A.pub, undefined, []) === null);
yes('…the chain is outside the signature (same signature as without it)', m1.u.length > 0 && checkManifest({ ...m1, chain: undefined }, A.pub, undefined, [ab]) === null);
yes('signed by the new key without its chain → refused by such a node', checkManifest({ ...m1, chain: undefined }, A.pub, undefined, []) !== null);
yes('after the handover the OLD key signs nothing that counts', checkManifest(m0, A.pub, undefined, [ab]) === 'the release signature is not valid');
const mx = signManifest(X, body(), [ax]);
yes('a thief with the old key: refused where the real handover is pinned (two handovers → stop)', /stolen/.test(checkManifest(mx, A.pub, undefined, [ab]) ?? ''));
yes('…and a real release carrying a forged handover is refused too, not installed', /stolen/.test(checkManifest({ ...m1, chain: [ab, ax] }, A.pub, undefined, []) ?? ''));
yes('a chain that is not a list → refused', checkManifest({ ...m1, chain: 'x' }, A.pub, undefined, []) !== null);
yes('any other extra field → refused', checkManifest({ ...m1, other: 1 }, A.pub, undefined, []) === 'malformed release manifest');
yes('a console wallet manifest follows the chain the same way', checkManifest(signManifest(B, body('xchain/cli-release'), [ab]), A.pub, 'xchain/cli-release', []) === null);

console.log('installers\' verifier (verify-release.cjs, any Node.js, no imports)');
{
  const src = readFileSync(join(ROOT, 'tools', 'public', 'verify-release.cjs'), 'utf8');
  const realPub = /^const PUB = '([0-9a-f]+)';$/m.exec(src)[1];
  const mkVerifier = (handovers) => {
    const f = join(tmp, `verify-${handovers.length}.cjs`);
    writeFileSync(f, src.replace(realPub, A.pub).replace(/^const HANDOVERS = .*;$/m, `const HANDOVERS = ${JSON.stringify(handovers)};`));
    return f;
  };
  const file = join(tmp, 'xchain.mjs');
  writeFileSync(file, pkg);
  const run = (verifier, m) => {
    const mf = join(tmp, 'xchain-cli.json');
    writeFileSync(mf, JSON.stringify(m));
    const r = spawnSync(process.execPath, [verifier, mf, file], { encoding: 'utf8' });
    try { return JSON.parse(r.stdout); } catch { return { ok: false, why: r.stdout + r.stderr }; }
  };
  const v0 = mkVerifier([]), v1 = mkVerifier([ab]);
  const cli = (kp, chain) => signManifest(kp, body('xchain/cli-release'), chain);
  yes('first key, no handovers → ok', run(v0, cli(A, [])).ok === true);
  const r1 = run(v0, cli(B, [ab]));
  yes('new key with its chain → ok (post-quantum half checked too)', r1.ok === true && r1.pq === true, JSON.stringify(r1));
  yes('new key without its chain → refused', run(v0, cli(B, [])).ok === false);
  yes('new key, the handover pinned in the verifier, no chain → ok', run(v1, cli(B, [])).ok === true);
  yes('old key after a pinned handover → refused', run(v1, cli(A, [])).ok === false);
  const r2 = run(v1, cli(X, [ax]));
  yes('a thief\'s handover against the pinned one → refused as stolen', r2.ok === false && /stolen/.test(r2.why), JSON.stringify(r2));
  yes('a changed wallet file → refused', (() => { writeFileSync(file, 'other'); const r = run(v0, cli(A, [])); writeFileSync(file, pkg); return r.ok === false; })());
  yes('the real verifier still pins the real first key and starts with no handovers', src.includes(realPub) && /^const HANDOVERS = \[\];$/m.test(src));
}

console.log('the rotation tool (tools/release-key-rotate.mjs), on a copy of the code');
{
  const R = join(tmp, 'repo');
  mkdirSync(join(R, 'tools'), { recursive: true });
  cpSync(join(ROOT, 'src'), join(R, 'src'), { recursive: true });
  cpSync(join(ROOT, 'tools', 'release-key-rotate.mjs'), join(R, 'tools', 'release-key-rotate.mjs'));
  const { Keystore, newEntropy } = await import('../src/keystore.mjs');
  const ks = new Keystore(join(R, 'keystore'));
  const OLD_PW = 'old password 123', NEW_PW = 'new password 456';
  ks.create('release', newEntropy(), OLD_PW);
  const oldPub = ks.unlock('release', OLD_PW).kp.pub;
  writeFileSync(join(R, 'src', 'release-pub.json'), JSON.stringify({ pub: oldPub, made: '2026-11-25' }));
  // answer the hidden prompts one at a time, each when it is asked (the tool reads a terminal)
  const shim = join(tmp, 'tty.mjs');
  writeFileSync(shim, `process.stdin.isTTY = true; process.stdin.setRawMode = () => process.stdin;\nawait import(${JSON.stringify('file:///' + join(R, 'tools', 'release-key-rotate.mjs').replace(/\\/g, '/'))});\n`);
  const out = await new Promise((done) => {
    const c = spawn(process.execPath, [shim], { cwd: R });
    let o = '', asked = 0, pos = 0;
    const answers = [[/TODAY's release key/, OLD_PW], [/NEW release key/, NEW_PW], [/Again/, NEW_PW]];
    c.stdout.on('data', (d) => {
      o += d;
      while (asked < answers.length) {
        const i = o.slice(pos).search(answers[asked][0]);
        if (i < 0) break;
        pos += i + 1;
        c.stdin.write(answers[asked++][1] + '\n');
        if (asked === answers.length) c.stdin.end();
      }
    });
    c.stderr.on('data', (d) => { o += d; });
    c.on('close', (code) => done({ code, o }));
    setTimeout(() => c.kill(), 60_000);
  });
  yes('the tool finishes', out.code === 0 && /release key replaced/.test(out.o), out.o.slice(-400));
  const pinned = JSON.parse(readFileSync(join(R, 'src', 'release-pub.json'), 'utf8'));
  const newPub = ks.info('release').pub;
  yes('the first key stays pinned and one handover is added', pinned.pub === oldPub && pinned.handovers?.length === 1 && pinned.made === '2026-11-25');
  yes('keystore/release.json is now the new key (new password)', newPub !== oldPub && ks.unlock('release', NEW_PW).kp.pub === newPub);
  const retired = readdirSync(join(R, 'keystore')).find((f) => f.startsWith('release-retired-'));
  yes('the old key is kept as release-retired-<date>.json', !!retired && JSON.parse(readFileSync(join(R, 'keystore', retired), 'utf8')).pub === oldPub);
  yes('no release-next.json is left behind', !existsSync(join(R, 'keystore', 'release-next.json')));
  yes('the pinned chain leads to the new key', currentKey(oldPub, pinned.handovers).pub === newPub);
  const nk = ks.unlock('release', NEW_PW).kp;
  yes('a release signed with the new key passes a node that knows only the old key', checkManifest(signManifest(nk, body(), chainFrom(oldPub, pinned.handovers)), oldPub, undefined, []) === null);
  yes('24 new words are printed', /24 WORDS FOR THE NEW RELEASE KEY/.test(out.o));
  const again = spawnSync(process.execPath, [shim], { cwd: R, input: 'wrong password 000\n', encoding: 'utf8', timeout: 30_000 });
  yes('run again with a wrong password → refused, nothing changes', again.status !== 0 && JSON.parse(readFileSync(join(R, 'src', 'release-pub.json'), 'utf8')).handovers.length === 1);
}

rmSync(tmp, { recursive: true, force: true });
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
