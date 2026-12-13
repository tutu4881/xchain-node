// xchain · signed releases: fetching, passing on to peers, installing
//
// Where a release comes from (any of them is enough — the signature, not the place, says it is genuine):
//   1. the release sites in XCHAIN_UPDATE_URL (comma separated) or, by default, SOURCES below: the project site and
//      its mirror on GitHub Releases;
//   2. other nodes: every node keeps the newest signed release it has (<data>/update/share) and passes it on over the
//      encrypted p2p channel (messages REL / RELGET / RELPART, only to peers whose HELLO says caps 'rel/1').
//      So releases keep spreading even if every site is gone, as long as one node somewhere has the package.
//
// A node installs a newer build only when (installed packages only, never a source checkout):
//   • the manifest is signed by the pinned release key (src/release.mjs),
//   • RELEASE_DELAY has passed since it was published (24 h: time to notice and withdraw a bad release),
//   • the package matches the signed SHA-384 and says it is that build,
//   • that build has not failed here before.
// Then it keeps the current code in <data>/update/previous, copies the new files over the install (never data/ or
// keystore/), saves the node's state and exits with code 75. Docker (--restart unless-stopped) or a supervisor starts
// it again on the new code. start.sh rolls back to the previous code if the new one fails to start three times.
// XCHAIN_AUTO_UPDATE=0 turns installing off (the node still passes releases on); XCHAIN_RELEASE_SHARE=0 turns that off too.
import { createHash } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { checkManifest, currentBuild, RELEASE_DELAY, releasePub } from './release.mjs';

export const SOURCES = ['https://xchaincorex.com/download', 'https://github.com/tutu4881/xchain-node/releases/latest/download'];
export const CAP = 'rel/1';
const EVERY = 6 * 3600_000;
const FIRST = Number(process.env.XCHAIN_UPDATE_FIRST_MS) || 2 * 60_000; // the delay can be shortened for tests; the 24 h after publishing cannot
const KEEP_OUT = new Set(['data', 'keystore', 'node_modules', '.git']);
const CHUNK = 512 * 1024;                 // base64 of it fits one p2p frame (1 MiB)
const MAX_PKG = 64 * 1024 * 1024;         // a package bigger than this is not taken from peers
const UP_DAY = 256 * 1024 * 1024;         // at most this much release data given to peers per day
const PART_GAP = 100;                     // ms between two RELGET from one peer
export const HEALTHY_AFTER = 10 * 60_000;

export function updateDir(data) { return join(data, 'update'); }
const sha384 = (b) => createHash('sha384').update(b).digest('hex');
const fits = (m, pkg) => pkg.length === m.size && sha384(pkg) === m.sha384;

// Copy the install's code (not data, not keys) from `from` to `to`.
function copyCode(from, to) {
  mkdirSync(to, { recursive: true });
  for (const e of readdirSync(from)) if (!KEEP_OUT.has(e)) cpSync(join(from, e), join(to, e), { recursive: true, force: true });
}

// The release this node keeps for its peers.
function loadShared(dir, pub) {
  try {
    const m = JSON.parse(readFileSync(join(dir, 'release.json'), 'utf8'));
    const pkg = readFileSync(join(dir, 'xchain-node.tar.gz'));
    if (checkManifest(m, pub) || !fits(m, pkg)) return null;
    if (!existsSync(join(dir, 'wallet', 'xchain-cli.json'))) unpackWallet(dir);
    return { m, pkg };
  } catch { return null; }
}

// The console wallet travels inside the signed node package (wallet/: xchain.mjs, its signed manifest and the two
// installers). Every node unpacks the newest one it keeps and serves it over HTTP (GET /wallet/…, /x, /x.sh), so the
// wallet can be installed from any node even when every site is gone. The files carry their own signature: whoever
// downloads them checks it (the installers and `xchain verify` do), so a node cannot pass off a changed copy.
export const WALLET_FILES = ['xchain.mjs', 'xchain-cli.json', 'x.ps1', 'x.sh'];
function unpackWallet(dir) {
  const work = join(dir, 'wallet.new');
  try {
    rmSync(work, { recursive: true, force: true });
    mkdirSync(work, { recursive: true });
    execFileSync('tar', ['-xzf', '../xchain-node.tar.gz', 'xchain-node/wallet'], { cwd: work, stdio: 'ignore' });
    const from = join(work, 'xchain-node', 'wallet');
    if (!WALLET_FILES.every((f) => existsSync(join(from, f)))) throw new Error('no wallet in this package');
    rmSync(join(dir, 'wallet'), { recursive: true, force: true });
    renameSync(from, join(dir, 'wallet'));
  } catch { /* an older package without the wallet: nothing to serve yet */ }
  rmSync(work, { recursive: true, force: true });
}
// Where this node serves the wallet from: the newest release it keeps, or else its own install.
export function walletDir(data, root) {
  const shared = join(updateDir(data), 'share', 'wallet');
  if (existsSync(join(shared, 'xchain-cli.json'))) return shared;
  const own = join(root, 'wallet');
  return existsSync(join(own, 'xchain-cli.json')) ? own : null;
}
function saveShared(dir, m, pkg) {
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'xchain-node.tar.gz.new'), pkg);
  writeFileSync(join(dir, 'release.json.new'), JSON.stringify(m));
  renameSync(join(dir, 'xchain-node.tar.gz.new'), join(dir, 'xchain-node.tar.gz'));
  renameSync(join(dir, 'release.json.new'), join(dir, 'release.json'));
  unpackWallet(dir);
}

export function startUpdater({ root, data, log, beforeExit = () => {}, node = null, install = true, pub = releasePub() }) {
  // `pub` is only ever passed by tests (their own throwaway release key); a node always uses the pinned key.
  if (!pub) { log('releases: no release key in this build'); return null; }
  const share = process.env.XCHAIN_RELEASE_SHARE !== '0';
  if (process.env.XCHAIN_AUTO_UPDATE === '0') install = false;
  if (!install && !share) { log('automatic updates are off (XCHAIN_AUTO_UPDATE=0, XCHAIN_RELEASE_SHARE=0)'); return null; }
  const sources = (process.env.XCHAIN_UPDATE_URL ? process.env.XCHAIN_UPDATE_URL.split(',') : SOURCES).map((s) => s.trim().replace(/\/+$/, '')).filter(Boolean);
  const dir = updateDir(data);
  const shareDir = join(dir, 'share');
  const build = currentBuild(root);
  const p2p = node?.p2p ?? null;
  let shared = share ? loadShared(shareDir, pub) : null;   // { m, pkg }
  const offers = new Map();                          // build → { m, peers: Set<peer id> }
  let fetching = null;                               // { build, peer, parts, n, done, fail, timer }
  let upDay = { day: 0, bytes: 0 };
  let waiting = null;
  log(`releases: build ${build || 'source'}, ${install ? 'installs' : 'does not install'} updates${share ? ', passes them on to peers' : ''}; sources ${sources.join(', ')}`);

  // ── p2p: tell peers what we have, answer their requests, take parts from them ──
  const announce = (to) => { if (shared && p2p) for (const p of to ?? p2p.peersWith(CAP)) p2p.send(p, { t: 'REL', m: shared.m }); };
  const keep = (m, pkg, from) => {
    if (!share || (shared && shared.m.build >= m.build)) return;
    try { saveShared(shareDir, m, pkg); } catch (e) { log(`release ${m.build} not kept for peers: ${e.message}`); return; }
    shared = { m, pkg };
    log(`release ${m.build} kept for peers (from ${from})`);
    announce();
  };
  if (p2p && share) {
    p2p.on('peer:up', (peer) => { if (peer.caps?.includes(CAP)) announce([peer]); });
    node.onRelease = (peer, msg) => {
      if (msg.t === 'REL') {
        const m = msg.m;
        // Audit 2026-12: a build we already have goes before the signature check (a peer resending a genuine manifest
        // cost a full hybrid signature check every time, with no strike).
        if (m && Number.isSafeInteger(m.build) && ((shared && m.build <= shared.m.build) || m.build <= build)) return;
        if (checkManifest(m, pub) || m.size > MAX_PKG) return p2p.strike(peer, 'bad REL');
        if ((shared && m.build <= shared.m.build) || m.build <= build) return;
        const o = offers.get(m.build) ?? { m, peers: new Set() };
        o.peers.add(peer.id);
        offers.set(m.build, o);
        if (!fetching) pull();
        return;
      }
      if (msg.t === 'RELGET') {
        const now = Date.now();
        if (now - (peer.relAt ?? 0) < PART_GAP) { // too soon: answer a little later (one waiting request per peer)
          if (!peer.relWait) peer.relWait = setTimeout(() => { peer.relWait = null; node.onRelease(peer, msg); }, PART_GAP);
          return;
        }
        peer.relAt = now;
        if (!shared || msg.build !== shared.m.build || !Number.isSafeInteger(msg.i) || msg.i < 0) return;
        const n = Math.ceil(shared.pkg.length / CHUNK);
        if (msg.i >= n) return;
        const day = Math.floor(now / 86_400_000);
        if (upDay.day !== day) upDay = { day, bytes: 0 };
        if (upDay.bytes > UP_DAY) return;
        const d = shared.pkg.subarray(msg.i * CHUNK, (msg.i + 1) * CHUNK);
        upDay.bytes += d.length;
        p2p.send(peer, { t: 'RELPART', build: shared.m.build, i: msg.i, n, d: d.toString('base64') });
        return;
      }
      if (msg.t === 'RELPART') {
        const f = fetching;
        if (!f || peer.id !== f.peer.id || msg.build !== f.m.build || msg.i !== f.parts.length || typeof msg.d !== 'string') return;
        const d = Buffer.from(msg.d, 'base64');
        if (d.length > CHUNK || (f.got += d.length) > f.m.size) return f.fail('too much data');
        f.parts.push(d);
        clearTimeout(f.timer);
        if (f.got < f.m.size) { f.ask(); return; }
        const pkg = Buffer.concat(f.parts);
        if (!fits(f.m, pkg)) { p2p.strike(peer, 'release does not match its manifest'); return f.fail('does not match the signed checksum'); }
        f.done(pkg);
      }
    };
  }

  // Fetch the newest offered release from peers, one peer at a time.
  const pull = () => {
    const best = [...offers.values()].sort((a, b) => b.m.build - a.m.build)[0];
    if (!best || (shared && best.m.build <= shared.m.build)) return;
    const peer = [...best.peers].map((id) => p2p.peers.get(id)).find((p) => p && !p.dropped);
    if (!peer) { offers.delete(best.m.build); return pull(); }
    best.peers.delete(peer.id);
    const f = fetching = { m: best.m, peer, parts: [], got: 0, timer: null };
    f.ask = () => {
      const p = p2p.peers.get(peer.id); // the connection may have been replaced by a newer one to the same peer
      if (!p) return f.fail('disconnected');
      f.timer = setTimeout(() => f.fail('no answer'), 15_000);
      p2p.send(p, { t: 'RELGET', build: f.m.build, i: f.parts.length });
    };
    f.fail = (why) => { clearTimeout(f.timer); if (fetching === f) fetching = null; log(`release ${f.m.build} from ${peer.name}: ${why}`); setTimeout(pull, 5000); };
    f.done = (pkg) => { clearTimeout(f.timer); fetching = null; offers.delete(f.m.build);
      try { keep(f.m, pkg, `peer ${peer.name}`); maybeInstall(f.m, pkg); } catch (e) { log(`release ${f.m.build}: ${e.message}`); } // the next check tries again
    };
    log(`release ${f.m.build}: fetching from peer ${peer.name}`);
    f.ask();
  };

  // ── sites ──
  const fromSites = async () => {
    let best = null;
    for (const base of sources) {
      try {
        const r = await fetch(`${base}/release.json`, { signal: AbortSignal.timeout(20_000) });
        if (!r.ok) continue;
        const m = await r.json();
        const bad = checkManifest(m, pub);
        if (bad) { log(`${base}: ${bad}`); continue; }
        if (!best || m.build > best.m.build) best = { m, base };
      } catch { /* the next source */ }
    }
    if (!best || best.m.build <= Math.max(build, shared?.m.build ?? 0)) return;
    for (const base of [best.base, ...sources.filter((s) => s !== best.base)]) {
      try {
        const pkg = Buffer.from(await (await fetch(`${base}/xchain-node.tar.gz`, { signal: AbortSignal.timeout(120_000) })).arrayBuffer());
        if (fits(best.m, pkg)) { keep(best.m, pkg, base); return { m: best.m, pkg }; }
        log(`${base}: build ${best.m.build} does not match the signed checksum`);
      } catch { /* the next source */ }
    }
  };

  const maybeInstall = (m, pkg) => {
    if (!install || m.build <= build || existsSync(join(dir, `bad-${m.build}`))) return;
    const at = m.published + RELEASE_DELAY;
    if (Date.now() < at) { if (waiting !== m.build) { waiting = m.build; log(`build ${m.build} is published; it installs after ${new Date(at).toISOString().slice(0, 16).replace('T', ' ')} UTC`); } return; }
    const work = join(dir, String(m.build));
    rmSync(work, { recursive: true, force: true });
    mkdirSync(work, { recursive: true });
    writeFileSync(join(work, 'xchain-node.tar.gz'), pkg);
    execFileSync('tar', ['-xzf', 'xchain-node.tar.gz'], { cwd: work });
    const fresh = join(work, 'xchain-node');
    if (currentBuild(fresh) !== m.build) { log(`build ${m.build}: the package says it is another build — not installed`); return; }
    rmSync(join(dir, 'previous'), { recursive: true, force: true });
    copyCode(root, join(dir, 'previous'));
    copyCode(fresh, root);
    writeFileSync(join(dir, 'pending.json'), JSON.stringify({ build: m.build, from: build, at: Date.now() }));
    rmSync(join(dir, 'boots'), { force: true });
    rmSync(work, { recursive: true, force: true });
    log(`✓ build ${m.build} installed (was ${build || 'source'}): restarting on the new code`);
    try { beforeExit(); } catch { /* the journal is append-only: a restart loses nothing that was sealed */ }
    setTimeout(() => process.exit(75), 1500);
  };

  const check = async () => {
    try {
      const got = await fromSites();
      const have = got ?? shared;
      if (have) maybeInstall(have.m, have.pkg);
      else if (!fetching && offers.size) pull();
    } catch (e) {
      log(`update check failed: ${e.message}`);
    }
  };
  const loop = () => setTimeout(async () => { await check(); loop(); }, EVERY + Math.floor(Math.random() * 30 * 60_000));
  setTimeout(async () => { await check(); loop(); }, FIRST);
  return { check, shared: () => shared?.m ?? null };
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
      log(`✓ update confirmed: running fine for ${HEALTHY_AFTER / 60_000} min (previous build ${b} kept for a manual rollback)`);
    }
  }, HEALTHY_AFTER);
}
