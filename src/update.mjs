// xchain · automatic node updates
//
// Every few hours the node reads <XCHAIN_UPDATE_URL>/release.json (default https://xchaincorex.com/download).
// It installs a newer build only when:
//   • the manifest is signed by the pinned release key (src/release.mjs),
//   • RELEASE_DELAY has passed since it was published (24 h: time to notice and withdraw a bad release),
//   • the downloaded package matches the signed SHA-384 and says it is that build,
//   • that build has not failed here before.
// Then it keeps the current code in <data>/update/previous, copies the new files over the install (never data/ or
// keystore/), saves the node's state and exits with code 75. Docker (--restart unless-stopped) or a supervisor starts
// it again on the new code. start.sh rolls back to the previous code if the new one fails to start three times.
// XCHAIN_AUTO_UPDATE=0 turns all of this off.
import { createHash } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { checkManifest, currentBuild, RELEASE_DELAY, releasePub } from './release.mjs';

const EVERY = 6 * 3600_000;
const FIRST = Number(process.env.XCHAIN_UPDATE_FIRST_MS) || 2 * 60_000; // the delay can be shortened for tests; the 24 h after publishing cannot
const KEEP_OUT = new Set(['data', 'keystore', 'node_modules', '.git']);
export const HEALTHY_AFTER = 10 * 60_000;

export function updateDir(data) { return join(data, 'update'); }

// Copy the install's code (not data, not keys) from `from` to `to`.
function copyCode(from, to) {
  mkdirSync(to, { recursive: true });
  for (const e of readdirSync(from)) if (!KEEP_OUT.has(e)) cpSync(join(from, e), join(to, e), { recursive: true, force: true });
}

export function startUpdater({ root, data, log, beforeExit = () => {} }) {
  if (process.env.XCHAIN_AUTO_UPDATE === '0') { log('⏸ automatic updates are off (XCHAIN_AUTO_UPDATE=0)'); return null; }
  if (!releasePub()) { log('⏸ automatic updates: no release key in this build'); return null; }
  const base = (process.env.XCHAIN_UPDATE_URL || 'https://xchaincorex.com/download').replace(/\/+$/, '');
  const dir = updateDir(data);
  const build = currentBuild(root);
  let waiting = null;
  log(`🔄 automatic updates on: build ${build || 'source'}, checking ${base}`);

  const check = async () => {
    try {
      const r = await fetch(`${base}/release.json`, { signal: AbortSignal.timeout(20_000) });
      if (!r.ok) return;
      const m = await r.json();
      const bad = checkManifest(m);
      if (bad) { log(`⚠ update skipped: ${bad}`); return; }
      if (m.build <= build || existsSync(join(dir, `bad-${m.build}`))) return;
      const at = m.published + RELEASE_DELAY;
      if (Date.now() < at) { if (waiting !== m.build) { waiting = m.build; log(`🔄 build ${m.build} is published; it installs after ${new Date(at).toISOString().slice(0, 16).replace('T', ' ')} UTC`); } return; }
      const pkg = Buffer.from(await (await fetch(`${base}/xchain-node.tar.gz`, { signal: AbortSignal.timeout(120_000) })).arrayBuffer());
      if (pkg.length !== m.size || createHash('sha384').update(pkg).digest('hex') !== m.sha384) { log(`⚠ build ${m.build}: the download does not match the signed checksum, will retry`); return; }
      const work = join(dir, String(m.build));
      rmSync(work, { recursive: true, force: true });
      mkdirSync(work, { recursive: true });
      writeFileSync(join(work, 'xchain-node.tar.gz'), pkg);
      execFileSync('tar', ['-xzf', 'xchain-node.tar.gz'], { cwd: work });
      const fresh = join(work, 'xchain-node');
      if (currentBuild(fresh) !== m.build) { log(`⚠ build ${m.build}: the package says it is another build — not installed`); return; }
      rmSync(join(dir, 'previous'), { recursive: true, force: true });
      copyCode(root, join(dir, 'previous'));
      copyCode(fresh, root);
      writeFileSync(join(dir, 'pending.json'), JSON.stringify({ build: m.build, from: build, at: Date.now() }));
      rmSync(join(dir, 'boots'), { force: true });
      rmSync(work, { recursive: true, force: true });
      log(`✅ build ${m.build} installed (was ${build || 'source'}): restarting on the new code`);
      try { beforeExit(); } catch { /* the journal is append-only: a restart loses nothing that was sealed */ }
      setTimeout(() => process.exit(75), 1500);
    } catch (e) {
      log(`⚠ update check failed: ${e.message}`);
    }
  };
  const loop = () => setTimeout(async () => { await check(); loop(); }, EVERY + Math.floor(Math.random() * 30 * 60_000));
  setTimeout(async () => { await check(); loop(); }, FIRST);
  return { check };
}

// After an update: once the node has run HEALTHY_AFTER and kept up with the network, the update is confirmed
// (start.sh will no longer roll it back).
export function confirmWhenHealthy({ data, log, height }) {
  const dir = updateDir(data);
  const p = join(dir, 'pending.json');
  if (!existsSync(p)) return;
  const h0 = height();
  setTimeout(() => {
    if (height() > h0) {
      rmSync(p, { force: true });
      rmSync(join(dir, 'boots'), { force: true });
      let b = '?'; try { b = JSON.parse(readFileSync(join(dir, 'previous', 'build.json'), 'utf8')).build; } catch { /* source */ }
      log(`✅ update confirmed: running fine for ${HEALTHY_AFTER / 60_000} min (previous build ${b} kept for a manual rollback)`);
    }
  }, HEALTHY_AFTER);
}
