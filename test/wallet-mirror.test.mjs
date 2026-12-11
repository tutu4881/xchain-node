// xchain · the console wallet served by nodes: node test/wallet-mirror.test.mjs [<dir with a signed xchain.mjs + xchain-cli.json>]
//   A node that keeps a signed release unpacks the wallet from it (wallet/ inside the package) and serves those files;
//   verify-release.cjs accepts them only when they are signed by the pinned release key and unchanged.
//   With a directory of real signed wallet files the check runs on them; without one, the signature part is skipped.
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, copyFileSync, rmSync, existsSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { Keypair } from '../src/crypto.mjs';
import { signManifest } from '../src/release.mjs';
import { startUpdater, updateDir, walletDir, WALLET_FILES } from '../src/update.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
let pass = 0, fail = 0;
const yes = (name, cond, extra = '') => { if (cond) { pass++; console.log(`  ✓ ${name}`); } else { fail++; console.log(`  ✗ ${name}${extra ? ': ' + extra : ''}`); } };
const verify = (...files) => { try { return JSON.parse(execFileSync(process.execPath, [join(ROOT, 'tools', 'public', 'verify-release.cjs'), ...files], { encoding: 'utf8' })); } catch (e) { return JSON.parse(e.stdout || '{"ok":false}'); } };

process.env.XCHAIN_UPDATE_URL = 'http://127.0.0.1:9'; // no site answers
process.env.XCHAIN_UPDATE_FIRST_MS = '600000';
const real = process.argv[2] ? resolve(process.argv[2]) : null;
const tmp = mkdtempSync(join(tmpdir(), 'xwallet-'));
try {
  // a package with wallet/ in it, as tools/release.mjs builds it
  const pkgDir = join(tmp, 'build', 'xchain-node');
  mkdirSync(join(pkgDir, 'wallet'), { recursive: true });
  writeFileSync(join(pkgDir, 'build.json'), '{"build":1900000001}\n');
  if (real) for (const f of ['xchain.mjs', 'xchain-cli.json']) copyFileSync(join(real, f), join(pkgDir, 'wallet', f));
  else { writeFileSync(join(pkgDir, 'wallet', 'xchain.mjs'), 'console.log(1)\n'); writeFileSync(join(pkgDir, 'wallet', 'xchain-cli.json'), '{}\n'); }
  for (const f of ['x.ps1', 'x.sh']) copyFileSync(join(ROOT, 'tools', 'public', f), join(pkgDir, 'wallet', f));
  execFileSync('tar', ['-czf', 'xchain-node.tar.gz', 'xchain-node'], { cwd: join(tmp, 'build') });
  const pkg = readFileSync(join(tmp, 'build', 'xchain-node.tar.gz'));
  const key = new Keypair('release-test');
  const m = signManifest(key, { build: 1900000001, sha384: createHash('sha384').update(pkg).digest('hex'), size: pkg.length, published: Date.now(), notes: 'test' });

  // a node that already keeps this release (fetched earlier from a site or a peer)
  const data = join(tmp, 'data');
  const share = join(updateDir(data), 'share');
  mkdirSync(share, { recursive: true });
  writeFileSync(join(share, 'release.json'), JSON.stringify(m));
  writeFileSync(join(share, 'xchain-node.tar.gz'), pkg);
  yes('no wallet before the node starts', walletDir(data, join(tmp, 'no-install')) === null);
  const up = startUpdater({ root: join(tmp, 'no-install'), data, log: () => {}, install: false, pub: key.pub });
  yes('the node keeps the release', up?.shared()?.build === 1900000001);
  const dir = walletDir(data, join(tmp, 'no-install'));
  yes('it unpacked the wallet from the package', dir !== null && WALLET_FILES.every((f) => existsSync(join(dir, f))));
  for (const f of WALLET_FILES) yes(`${f} is byte for byte the packed one`, dir && readFileSync(join(dir, f)).equals(readFileSync(join(pkgDir, 'wallet', f))));
  yes('the unpack folder is gone', !existsSync(join(share, 'wallet.new')));

  // what a downloader checks
  if (real) {
    const ok = verify(join(dir, 'xchain-cli.json'), join(dir, 'xchain.mjs'));
    yes('the served wallet passes the release check', ok.ok === true, JSON.stringify(ok));
    const changed = join(tmp, 'changed.mjs');
    writeFileSync(changed, Buffer.concat([readFileSync(join(dir, 'xchain.mjs')), Buffer.from('\n')]));
    yes('a changed wallet file is refused', verify(join(dir, 'xchain-cli.json'), changed).ok === false);
    const forged = join(tmp, 'forged.json');
    const fm = JSON.parse(readFileSync(join(dir, 'xchain-cli.json'), 'utf8'));
    writeFileSync(forged, JSON.stringify({ ...fm, build: fm.build + 1 }));
    yes('a manifest with a changed build is refused', verify(forged).ok === false);
    const other = signManifest(key, { kind: 'xchain/cli-release', build: fm.build + 1, sha384: fm.sha384, size: fm.size, published: Date.now(), notes: '' });
    writeFileSync(forged, JSON.stringify(other));
    yes('a manifest signed by another key is refused', verify(forged).ok === false);
  } else console.log('  · no signed wallet given: the signature checks are skipped');

  // a package without wallet/ (older releases): nothing to serve, nothing breaks
  rmSync(join(share, 'wallet'), { recursive: true, force: true });
  rmSync(join(pkgDir, 'wallet'), { recursive: true, force: true });
  execFileSync('tar', ['-czf', 'xchain-node.tar.gz', 'xchain-node'], { cwd: join(tmp, 'build') });
  const old = readFileSync(join(tmp, 'build', 'xchain-node.tar.gz'));
  const om = signManifest(key, { build: 1900000002, sha384: createHash('sha384').update(old).digest('hex'), size: old.length, published: Date.now(), notes: 'old' });
  const data2 = join(tmp, 'data2'), share2 = join(updateDir(data2), 'share');
  mkdirSync(share2, { recursive: true });
  writeFileSync(join(share2, 'release.json'), JSON.stringify(om));
  writeFileSync(join(share2, 'xchain-node.tar.gz'), old);
  const up2 = startUpdater({ root: join(tmp, 'no-install'), data: data2, log: () => {}, install: false, pub: key.pub });
  yes('an older package without the wallet still loads', up2?.shared()?.build === 1900000002);
  yes('and the node serves no wallet', walletDir(data2, join(tmp, 'no-install')) === null);
} finally {
  rmSync(tmp, { recursive: true, force: true });
}
console.log(`\n${fail ? '✗' : '✓'} ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
