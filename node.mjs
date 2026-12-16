// xchain · runs one node
//
//   node node.mjs 1                      node 1: TCP :9001, HTTP :9101
//   node node.mjs 4 --bootstrap 9001     knows only node 1, finds the rest itself
//
// TCP — the xchain network (its own protocol, see src/wire.mjs).
// HTTP — localhost only: the page, the CLI, the wallet. Nodes do not use HTTP between each other.

import http from 'node:http';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { XNode } from './src/xnode.mjs';
import { renderSVG } from './src/viz.mjs';
import { sealKey } from './src/seal.mjs';
import { mainnetMarker, MAINNET_AT } from './src/mainnet.mjs';
import { fmt, count } from './src/ranges.mjs';
import { senderOf, outputsOf } from './src/x.mjs';
import { PROTOCOL_VERSION, TICKER, UNIT } from './src/params.mjs';
import { addressOf as addressOfPub } from './src/crypto.mjs';
import { parseJson } from './src/wire.mjs';
import { startUpdater, confirmWhenHealthy, walletDir, WALLET_FILES } from './src/update.mjs';
import { currentBuild } from './src/release.mjs';
import { ROOT, DATA, MAX_NODES, tcpPort, loadConfig, listWallets, allNames, resolveAddress, makeNameOf, loadValidatorKey, listValidatorKeys, loadWallet } from './src/common.mjs';
import { buildX } from './src/lattice.mjs';
import { pickUnits } from './src/nickops.mjs';
import { hashReserved } from './src/nick.mjs';

const argv = process.argv.slice(2);
const k = Number(argv[0]);
if (!Number.isInteger(k) || k < 1 || k > MAX_NODES) {
  console.error(`Usage: node node.mjs <1..${MAX_NODES}> [--bootstrap 9001,9002]`);
  process.exit(1);
}
const bi = argv.indexOf('--bootstrap');
// Peers: --bootstrap 9001,9002 (local ports) or XCHAIN_PEERS=host:port,host:port (over the internet).
const envPeers = (process.env.XCHAIN_PEERS ?? '').split(',').map((s) => s.trim()).filter(Boolean);
const bootstrap = [
  ...(bi >= 0 ? argv[bi + 1].split(',').map((s) => (/^\d+$/.test(s) ? Number(s) : s)) : k === 1 || envPeers.length ? [] : [tcpPort(1)]),
  ...envPeers,
];
// The node listens on TCP at XCHAIN_P2P_HOST (default 127.0.0.1) and tells others its address XCHAIN_ANNOUNCE (host:port).
const P2P_HOST = process.env.XCHAIN_P2P_HOST || '127.0.0.1';
const ANNOUNCE = process.env.XCHAIN_ANNOUNCE || null;

// Display name: the nick from the chain (under a seal), otherwise the local wallet name, otherwise the start of the address.
const localName = makeNameOf();
let node = null;
const nameOf = (a) => {
  const nick = node?.nickOf(a);
  return nick ? `@${nick}` : localName(a);
};
node = new XNode({
  id: `node${k}`,
  port: Number(process.env.XCHAIN_P2P_PORT) || tcpPort(k),
  config: loadConfig(),
  bootstrap,
  p2pHost: P2P_HOST,
  announce: ANNOUNCE,
  // XCHAIN_PUBLIC_API=https://… — this node's public API; peers pass it on, wallets use it as a spare node (GET /nodes).
  api: process.env.XCHAIN_PUBLIC_API || null,
  file: join(DATA, `node${k}.json`),
  nameOf,
  validatorKey: loadValidatorKey(`node${k}`),
  validatorName: (pub) => listValidatorKeys().find((v) => v.pub === pub)?.name ?? null,
  // XCHAIN_KEEP_VOTES=N — a non-archive node: votes of only the last N seals (and epoch changes), a much smaller journal.
  keepVotes: Number(process.env.XCHAIN_KEEP_VOTES) || null,
});
node.on('log', (m) => console.log(m));

// ───────────── HTTP for control (127.0.0.1 only) ─────────────

function readBody(req, limit = 1_000_000) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) { reject(new Error('request too large')); req.destroy(); } else chunks.push(c);
    });
    req.on('end', () => {
      try { resolve(chunks.length ? parseJson(Buffer.concat(chunks)) : {}); } catch { reject(new Error('bad JSON')); }
    });
    req.on('error', reject);
  });
}

function status() {
  const L = node.lattice;
  const pick = (ids) => [...ids].filter((id) => node.pool.has(id)).map((id) => ({ id, text: node.describe(node.pool.get(id)) }));
  return {
    id: node.id,
    tcp: node.p2p.port,
    online: node.p2p.online,
    fingerprint: node.fingerprint(),
    xs: L.size - 1,
    final: node.final.size - 1,
    pending: node.pendingIds().length,
    consensus: node.consensus.info(),
    mainnet: mainnet(),
    stake: node.stakeInfo(),
    seals: node.seals.slice(-6).map((_, j) => node.sealEntry(node.seals.length - Math.min(6, node.seals.length) + j)).reverse().map(({ seal, votes }) => ({
      h: seal.h, xs: seal.xs.length, votes: votes?.length ?? 0, round: seal.r,
      proposer: node.consensus.vname(seal.proposer), time: seal.time,
    })),
    sealCount: node.seals.length,
    storage: { archive: node.keepRecentVotes === null, votesFrom: node.votesFrom(), snapshotAt: node.lastSnapAt },
    rejected: pick([...node.dead].filter(([, w]) => w === 'rejected').map(([id]) => id)),
    cancelled: pick([...node.dead].filter(([, w]) => w === 'cancelled').map(([id]) => id)),
    blocked: pick(node.blocked),
    holding: node.pendingIds().map((id) => node.lattice.xs.get(id))
      .filter((x) => x.hold > 0 && node.deadline(x) > Date.now())
      .map((x) => ({ id: x.z, text: node.describe(x), left: node.deadline(x) - Date.now() })),
    candidates: node.sealCandidates().length,
    orphans: [...node.orphans.values()].map((o) => ({ id: o.x.z, text: node.describe(o.x), waiting: o.waiting.size })),
    conflicts: L.conflicts.filter((c) => !node.dead.has(c.x.z)).map((c) => ({ id: c.x.z, text: node.describe(c.x), msg: c.msg })),
    peers: [...node.p2p.peers.values()].map((p) => ({ id: p.name, key: p.id, addr: p.addr, port: p.port, outbound: p.outbound, ip: p.ip, validator: p.validator ? node.validatorName(p.validator) : null })),
    p2pId: node.p2p.id, announce: node.p2p.announce,
    known: [...node.p2p.known],
    balances: allNames().map((w) => {
      const b = L.balance(w.address);
      return { name: w.name, count: b.count, ranges: fmt(b.ranges) };
    }),
    events: node.events.slice(-14).reverse(),
  };
}

// Audit: there used to be Access-Control-Allow-Origin: * here — any site in a browser could switch the node off (/offline).
// Now: only requests to 127.0.0.1/localhost (protection from DNS rebinding) and only from the pages of xchain nodes themselves.
const LOCAL_HOST = /^(127\.0\.0\.1|localhost)(:\d+)?$/;
const LOCAL_ORIGIN = /^http:\/\/(127\.0\.0\.1|localhost):91\d\d$/;
// Sites allowed to call the node from a browser (SDK). E.g.: XCHAIN_ORIGINS=http://localhost:5173,https://example.com
const SITE_ORIGINS = new Set((process.env.XCHAIN_ORIGINS ?? '').split(',').map((s) => s.trim()).filter(Boolean));
const DEV = Boolean(loadConfig().rules?.dev); // test commands (/offline, /debug/vote) — only in a test network
const TESTNET = Boolean(loadConfig().rules?.testnet);

// Public mode: this node listens on 0.0.0.0:$PORT and accepts any host name,
// but browser requests — only from XCHAIN_ORIGINS. Other nodes in the container stay on 127.0.0.1.
const PUBLIC = process.env.XCHAIN_PUBLIC === String(k);
// The mainnet start (src/mainnet.mjs): only on the main network. A test network may set its own moment to try it out.
const MAINNET_TEST_AT = (DEV || TESTNET) && Number(process.env.XCHAIN_MAINNET_AT) > 0 ? Number(process.env.XCHAIN_MAINNET_AT) : null;
const findMainnet = !DEV && !TESTNET ? mainnetMarker(MAINNET_AT) : MAINNET_TEST_AT ? mainnetMarker(MAINNET_TEST_AT) : null;
const mainnet = () => (findMainnet ? findMainnet(node.seals) : null);
const LISTEN_PORT = PUBLIC && process.env.PORT ? Number(process.env.PORT) : Number(process.env.XCHAIN_HTTP_PORT) || 9100 + k;

// Who is calling. Audit 2026-12: the FIRST X-Forwarded-For entry is whatever the client wrote there (proxies add theirs
// at the end), so a limit keyed by it was skipped by sending a new header each time. Now: the header the proxy in front
// sets and overwrites (XCHAIN_IP_HEADER; default cf-connecting-ip, which Cloudflare always replaces — a node behind
// no Cloudflare sets XCHAIN_IP_HEADER=none), else the LAST X-Forwarded-For entry (added by the proxy next to us),
// else the socket. Behind Cloudflare, an address that skips it (another domain of the host) still lets a client write
// that header itself: remove such domains from a public node.
const IP_HEADER = (process.env.XCHAIN_IP_HEADER ?? 'cf-connecting-ip').trim().toLowerCase();
function clientIp(req) {
  const own = IP_HEADER && IP_HEADER !== 'none' ? String(req.headers[IP_HEADER] ?? '').trim() : '';
  if (own) return own.slice(0, 64);
  const xff = String(req.headers['x-forwarded-for'] ?? '').split(',').map((s) => s.trim()).filter(Boolean);
  return (xff.length ? xff[xff.length - 1] : String(req.socket.remoteAddress ?? '')).slice(0, 64);
}

// Rate limit per IP (public mode only): POST — 30/min, GET — 300/min.
const ipHits = new Map();
function tooMany(req, post) {
  if (!PUBLIC) return false;
  const ip = clientIp(req);
  const now = Date.now(), key = ip + (post ? '|p' : '|g');
  const e = ipHits.get(key) ?? { n: 0, t: now };
  if (now - e.t > 60_000) { e.n = 0; e.t = now; }
  e.n++;
  ipHits.set(key, e);
  if (ipHits.size > 50_000) { // drop only the windows that are over (a flood of new IPs no longer resets everyone's count)
    for (const [k2, v] of ipHits) if (now - v.t > 60_000) ipHits.delete(k2);
    if (ipHits.size > 50_000) ipHits.clear();
  }
  return e.n > (post ? 30 : 300);
}

// Test network faucet: XCHAIN_FAUCET=wallet name in data/wallets. 2 XPC once per address, ≤ 20/h per IP, ≤ 500/day.
const FAUCET = process.env.XCHAIN_FAUCET && (DEV || TESTNET) ? loadWallet(process.env.XCHAIN_FAUCET) : null;
const faucetGiven = new Set();
const faucetIp = new Map();
let faucetDay = { d: '', n: 0 };
let faucetBusy = Promise.resolve();
async function faucet(address, ip) {
  if (!FAUCET) return { code: 404, body: { error: 'there is no faucet' } };
  if (!/^x[0-9a-f]{48}$/.test(address ?? '')) return { code: 400, body: { error: 'an x… address' } };
  if (faucetGiven.has(address) || node.lattice.balance(address).count > 0) return { code: 429, body: { error: 'this address already has XPC' } };
  const day = new Date().toISOString().slice(0, 10);
  if (faucetDay.d !== day) faucetDay = { d: day, n: 0 };
  if (faucetDay.n >= 500) return { code: 429, body: { error: 'the faucet is empty for today' } };
  const hour = Math.floor(Date.now() / 3_600_000);
  const fi = faucetIp.get(ip);
  if (fi && fi.h === hour && fi.n >= 20) return { code: 429, body: { error: 'too many requests from this IP; try in an hour' } };
  faucetGiven.add(address);
  faucetIp.set(ip, { h: hour, n: fi && fi.h === hour ? fi.n + 1 : 1 });
  faucetDay.n++;
  // one at a time: the faucet's account line is sequential
  const run = faucetBusy.then(async () => {
    const free = node.accountView(FAUCET.address).filter((u) => !u.lock && !u.maturing);
    const ranges = pickUnits(free, 2 * UNIT);
    if (!ranges) throw new Error('the faucet is out of XPC');
    const x = buildX(FAUCET, { net: node.net, work: node.requiredBits(), head: node.lattice.head(FAUCET.address), unspent: free }, address, ranges, { hold: 0 });
    const r = node.receive(x);
    if (r.status !== 'ok') throw new Error(r.error ?? r.status);
    return x.z;
  });
  faucetBusy = run.catch(() => {});
  try { return { code: 200, body: { ok: true, id: await run } }; }
  catch (e) { faucetGiven.delete(address); return { code: 503, body: { error: e.message } }; }
}

// One ledger action as /history and /recent show it.
function historyItem(o) {
  const from = senderOf(o);
  const nick = (a) => (a ? node.nickOf(a) : null);
  return {
    id: o.z, time: o.mint ? node.sealTimeOf(o.z) : o.time, kind: o.mint ? 'reward' : o.lock ? 'stake' : o.nick ? 'nick-' + o.nick.op : 'transfer',
    from, to: o.to, fromNick: nick(from), toNick: nick(o.to), amount: count(outputsOf(o)), nick: o.nick?.name ?? null,
    memo: o.memo ?? null, state: node.stateOf(o.z),
  };
}

// One request can spoil only itself: whatever goes wrong while it is handled, the node keeps running.
const server = http.createServer((req, res) => {
  handle(req, res).catch(() => {
    if (res.headersSent || res.destroyed) return res.destroy();
    res.writeHead(400, { 'content-type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ error: 'bad request' }));
  });
});

async function handle(req, res) {
  const origin = req.headers.origin;
  const send = (code, body, type = 'application/json; charset=utf-8') => {
    res.writeHead(code, { 'content-type': type });
    res.end(typeof body === 'string' ? body : JSON.stringify(body));
  };
  if (!PUBLIC && !LOCAL_HOST.test(req.headers.host ?? '')) return send(403, { error: '127.0.0.1 only' });
  if (tooMany(req, req.method === 'POST')) return send(429, { error: 'too many requests' });
  if (origin !== undefined) {
    if (!LOCAL_ORIGIN.test(origin) && !SITE_ORIGINS.has(origin)) return send(403, { error: 'another site cannot control this node' });
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Headers', 'content-type');
    res.setHeader('Vary', 'Origin');
  }
  if (req.method === 'OPTIONS') return send(204, '');
  const url = new URL(req.url, 'http://127.0.0.1');
  const route = `${req.method} ${url.pathname}`;
  // A site (SDK) can only read and submit signed objects — the node's test commands are not available to it.
  if (origin !== undefined && SITE_ORIGINS.has(origin) && (url.pathname === '/offline' || url.pathname.startsWith('/debug'))) return send(403, { error: 'not available to sites' });
  // Publicly — only reading, submitting signed objects and the faucet; control and heavy pages are closed.
  if (PUBLIC && (url.pathname === '/offline' || url.pathname.startsWith('/debug') || url.pathname === '/lattice.svg' || url.pathname === '/')) return send(404, { error: 'no such path' });
  try {
    if (route === 'GET /') return send(200, readFileSync(join(ROOT, 'net.html'), 'utf8'), 'text/html; charset=utf-8');
    if (route === 'GET /status') return send(200, status());
    // The console wallet and its installers, from the newest signed release this node keeps (src/update.mjs):
    //   irm https://<node>/x | iex  ·  curl -fsSL https://<node>/x.sh | sh  ·  GET /wallet/xchain.mjs, /wallet/xchain-cli.json
    // The files are signed by the release key; the installers check that, so serving them needs no trust in this node.
    {
      const w = route === 'GET /x' ? 'x.ps1' : route === 'GET /x.sh' ? 'x.sh' : req.method === 'GET' && url.pathname.startsWith('/wallet/') ? url.pathname.slice(8) : null;
      if (w !== null) {
        const dir = WALLET_FILES.includes(w) ? walletDir(DATA, ROOT) : null;
        if (!dir) return send(404, { error: WALLET_FILES.includes(w) ? 'this node keeps no wallet release yet' : 'no such file' });
        return send(200, readFileSync(join(dir, w), 'utf8'), w.endsWith('.json') ? 'application/json; charset=utf-8' : 'text/plain; charset=utf-8');
      }
    }
    if (route === 'GET /lattice.svg') {
      const rejected = new Set([...node.dead].filter(([, w]) => w === 'rejected').map(([id]) => id));
      return send(200, renderSVG(node.lattice, nameOf, { final: node.final.xs, rejected }), 'image/svg+xml; charset=utf-8');
    }
    if (route === 'GET /validators') return send(200, { ...node.stakeInfo(), keys: listValidatorKeys() });
    if (route === 'GET /seals') {
      const last = Number(url.searchParams.get('last') ?? 0); // ?last=12 — only the latest (for the panel)
      const want = Number.isSafeInteger(last) && last > 0 ? last : PUBLIC ? 200 : node.seals.length;
      const n0 = Math.max(0, node.seals.length - Math.min(want, PUBLIC ? 200 : want));
      const list = node.seals.slice(n0).map((_, j) => node.sealEntry(n0 + j));
      const startH = mainnet()?.seal?.h ?? null;
      return send(200, list.map(({ seal, votes }) => ({ ...(seal.h === startH ? { mainnetStart: true } : {}),
        epochEnd: seal.next !== null, mint: seal.mint.outs.reduce((s, o) => s + o.ranges.reduce((q, [a, b]) => q + b - a + 1, 0), 0),
        h: seal.h, r: seal.r, proposer: node.consensus.vname(seal.proposer), time: seal.time,
        voters: [...votes.map((v) => v.voter), ...node.consensus.lateVoters(seal.h)].map((p) => node.consensus.vname(p)), late: node.consensus.lateVoters(seal.h).map((p) => node.consensus.vname(p)),
        xs: seal.xs.map((id) => node.describe(node.pool.get(id))),
      })));
    }
    if (route === 'GET /config') return send(200, { net: node.lattice.net, work: node.lattice.work });
    // The public network config (genesis, set, rules) — a new node joins with it (node cli.mjs join). No secrets here.
    if (route === 'GET /netconfig') { const c = loadConfig(); return send(200, { ...c, reservedNicks: hashReserved(c.reservedNicks ?? []) }); }
    // Everything the site SDK needs, in one request.
    if (route === 'GET /chain') {
      const cfg = loadConfig();
      return send(200, {
        net: node.lattice.net, protocol: PROTOCOL_VERSION, build: currentBuild(ROOT) || null, commit: (process.env.XCHAIN_COMMIT || '').slice(0, 12) || null, ticker: TICKER, unit: UNIT, dev: DEV, testnet: TESTNET, faucet: Boolean(FAUCET),
        work: node.workInfo().bits, feeAddress: node.rules.feeAddress ?? cfg.genesis.to, nickFee: node.rules.nickFee,
        nickWork: cfg.nickWork ?? { short: 8, mid: 4, long: 0 }, reserved: hashReserved(cfg.reservedNicks ?? []),
        height: node.seals.length, mainnet: mainnet(), imperator: node.imperator, reservedOwner: cfg.reservedOwner ?? cfg.genesis.to,
      });
    }
    // Public APIs of this node and the peers it is connected to: wallets keep them as spare nodes.
    if (route === 'GET /nodes') {
      const apis = [node.p2p.api, ...[...node.p2p.peers.values()].map((p) => p.api)].filter(Boolean);
      return send(200, { nodes: [...new Set(apis)].slice(0, 32) });
    }
    // Short public network figures (bots, console, counters): height, last seal, holders, set.
    if (route === 'GET /stats') {
      const s = node.stakeInfo();
      const last = node.seals.length ? node.sealEntry(node.seals.length - 1)?.seal : null;
      return send(200, {
        net: node.lattice.net, ticker: TICKER, unit: UNIT, main: !DEV && !TESTNET, testnet: TESTNET,
        height: node.seals.length, mainnet: mainnet(), lastSeal: last ? { h: last.h, time: last.time, proposer: node.consensus.vname(last.proposer), xs: last.xs.length } : null,
        heartbeatMs: node.rules.heartbeatMs, epoch: s.epoch, validators: s.set.length,
        holders: node.holders(), nicks: s.supply.nicks, services: [...node.finalRanks.services.values()].filter((x) => x.status === 'active').length, circulating: s.supply.circulating, minted: s.supply.minted, burned: s.supply.burned, inEscrow: s.supply.inEscrow,
      });
    }
    // History of an address (newest first): transfers, nicks, rewards. ?limit=50
    if (req.method === 'GET' && url.pathname.startsWith('/history/')) {
      const who = decodeURIComponent(url.pathname.slice('/history/'.length));
      const address = who.startsWith('@') ? node.addressOfNick(who) : who;
      if (!/^x[0-9a-f]{48}$/.test(address ?? '')) return send(404, { error: 'an x… address or @nick' });
      // ?before=N — continue below position N (the `next` of the previous page) · ?rewards=0 — leave seal rewards out
      const limit = Math.min(200, Math.max(1, Number(url.searchParams.get('limit') ?? 50) || 50));
      const order = node.lattice.order;
      const before = Number(url.searchParams.get('before'));
      const start = Number.isSafeInteger(before) && before > 0 && before <= order.length ? before - 1 : order.length - 1;
      const noRewards = url.searchParams.get('rewards') === '0';
      const out = [];
      let i = start;
      for (; i >= 0 && out.length < limit; i--) {
        const o = node.lattice.xs.get(order[i]);
        if (!o || o.genesis || (noRewards && o.mint)) continue;
        const from = senderOf(o);
        if (from !== address && o.to !== address) continue;
        out.push({ ...historyItem(o), dir: from === address && o.to === address ? 'self' : from === address ? 'out' : 'in' });
      }
      return send(200, { address, items: out, next: i >= 0 ? i + 1 : null });
    }
    // Latest actions on the whole network (newest first), seal rewards left out: GET /recent?limit=30
    if (route === 'GET /recent') {
      const limit = Math.min(100, Math.max(1, Number(url.searchParams.get('limit') ?? 30) || 30));
      const out = [];
      const order = node.lattice.order;
      for (let i = order.length - 1; i >= 0 && out.length < limit; i--) {
        const o = node.lattice.xs.get(order[i]);
        if (!o || o.genesis || o.mint) continue;
        out.push(historyItem(o));
      }
      return send(200, { items: out });
    }
    // For the schematic (/map): a raw seal with votes (votes without signatures, so megabytes are not pulled) and a raw object.
    if (req.method === 'GET' && url.pathname.startsWith('/sealraw/')) {
      const h = Number(url.pathname.slice('/sealraw/'.length));
      const e = node.sealEntry(h - 1);
      if (!e) return send(404, { error: 'no such seal' });
      return send(200, { seal: e.seal, votes: e.votes.map((v) => ({ h: v.h, r: v.r, kind: v.kind, seal: v.seal, voter: node.consensus.vname(v.voter), sigBytes: v.u.length / 2 })) });
    }
    // Ledger for the schematic: for each seal — who sent how much (units) to whom, what the object is, who got the reward.
    if (route === 'GET /ledger') {
      const lastN = Math.min(500, Math.max(1, Number(url.searchParams.get('last') ?? 120) || 120));
      const cnt = (rs) => (rs ?? []).reduce((s, [a, b]) => s + b - a + 1, 0);
      const addrOf = (pub) => (typeof pub === 'string' && pub.length > 100 ? addressOfPub(pub) : null);
      return send(200, {
        names: Object.fromEntries(allNames().map((w) => [w.address, w.name])),
        seals: node.seals.slice(-lastN).map((_, j, arr) => node.sealEntry(node.seals.length - arr.length + j)).map(({ seal, votes }) => ({
          h: seal.h, time: seal.time, r: seal.r, epochEnd: seal.next !== null, proposer: node.consensus.vname(seal.proposer), voters: [...votes.map((v) => v.voter), ...node.consensus.lateVoters(seal.h)].map((p) => node.consensus.vname(p)), late: node.consensus.lateVoters(seal.h).map((p) => node.consensus.vname(p)),
          xs: seal.xs.map((id) => {
            const o = node.pool.get(id);
            if (!o) return { id, k: '?' };
            const k = o.kind ?? (o.lock ? 'stake' : o.nick ? `nick-${o.nick.op}` : 'x');
            const from = o.from ? addrOf(o.from) : o.account ?? null;
            const to = o.to ?? null;
            return { id, k, from, to, n: Array.isArray(o.moves) ? cnt(o.moves.flatMap((m) => m.ranges)) : 0, text: node.describe(o) };
          }),
          mint: seal.mint.outs.map((o) => ({ to: o.to, n: cnt(o.ranges) })),
        })),
      });
    }
    if (req.method === 'GET' && url.pathname.startsWith('/xraw/')) {
      const o = node.pool.get(url.pathname.slice('/xraw/'.length));
      return o ? send(200, o) : send(404, { error: 'no such object' });
    }
    // Services and ranks (src/ranks.mjs). ?status=active|applied|suspended|rejected|closed
    if (route === 'GET /services') return send(200, node.servicesView({ status: url.searchParams.get('status') || null }));
    if (req.method === 'GET' && url.pathname.startsWith('/service/')) {
      const s = node.finalRanks.services.get(url.pathname.slice('/service/'.length));
      return s ? send(200, node.serviceView(s)) : send(404, { error: 'no such service' });
    }
    if (req.method === 'GET' && url.pathname.startsWith('/rank/')) {
      const who = decodeURIComponent(url.pathname.slice('/rank/'.length));
      const address = who.startsWith('@') ? node.addressOfNick(who) : who;
      if (!/^x[0-9a-f]{48}$/.test(address ?? '')) return send(404, { error: 'an x… address or @nick' });
      return send(200, { address, nick: node.nickOf(address), ...node.rankOf(address) });
    }
    // Escrow deals (src/escrow.mjs): one deal and all deals of an address (as buyer, seller or arbiter).
    if (req.method === 'GET' && url.pathname.startsWith('/escrow/')) {
      const e = node.escrowView(url.pathname.slice('/escrow/'.length));
      return e ? send(200, e) : send(404, { error: 'no such deal' });
    }
    if (req.method === 'GET' && url.pathname.startsWith('/escrows/')) {
      const who = decodeURIComponent(url.pathname.slice('/escrows/'.length));
      const address = who.startsWith('@') ? node.addressOfNick(who) : who;
      if (!/^x[0-9a-f]{48}$/.test(address ?? '')) return send(404, { error: 'an x… address or @nick' });
      return send(200, { address, escrows: node.escrowsOf(address) });
    }
    // How much work (bits) a wallet should compute now — grows under load.
    if (route === 'GET /work') return send(200, node.workInfo());
    // Proposals, votes, results, protocol version.
    if (route === 'GET /gov') return send(200, node.govView());
    // The network rules in force (including changes accepted by a vote).
    if (route === 'GET /rules') return send(200, { ...node.rules, netVersion: node.netVersion });
    if (route === 'GET /wallets') return send(200, listWallets());

    if (req.method === 'GET' && url.pathname.startsWith('/x/')) {
      const id = url.pathname.slice(3);
      return send(200, { state: node.stateOf(id), h: node.sealedAt(id), sealTime: node.sealTimeOf(id) });
    }

    if (req.method === 'GET' && url.pathname.startsWith('/pending/')) {
      return send(200, node.pendingOf(resolveAddress(decodeURIComponent(url.pathname.slice('/pending/'.length)))));
    }

    // Nick → address (only nicks under a seal).
    if (req.method === 'GET' && url.pathname.startsWith('/nick/')) {
      const nick = decodeURIComponent(url.pathname.slice('/nick/'.length));
      const address = node.addressOfNick(nick);
      return address ? send(200, { nick: nick.replace(/^@/, '').toLowerCase(), address, ver: node.nickVersion(nick) }) : send(404, { error: `no nick ${nick} (or it is not sealed yet)` });
    }

    // Account profile: by address, @nick or local name.
    if (req.method === 'GET' && url.pathname.startsWith('/profile/')) {
      const who = decodeURIComponent(url.pathname.slice('/profile/'.length));
      const address = who.startsWith('@') ? node.addressOfNick(who) : resolveAddress(who);
      if (!address) return send(404, { error: `no nick ${who}` });
      return send(200, node.profileView(address));
    }

    // Guardians: protection settings, delayed changes, recovery request, whom this address guards.
    if (req.method === 'GET' && url.pathname.startsWith('/guard/')) {
      const who = decodeURIComponent(url.pathname.slice('/guard/'.length));
      const address = who.startsWith('@') ? node.addressOfNick(who) : resolveAddress(who);
      if (!address) return send(404, { error: `no nick ${who}` });
      return send(200, node.guardView(address));
    }

    // Proof for a light client: token history + seal certificates.
    if (req.method === 'GET' && url.pathname.startsWith('/proof/')) {
      const n = Number(url.pathname.slice('/proof/'.length));
      if (!Number.isSafeInteger(n) || n < 1) return send(400, { error: 'a token number' });
      const p = node.proof(n, { through: Number(url.searchParams.get('through')) || 0 });
      return p ? send(200, p) : send(404, { error: `no token #${n}` });
    }

    // The header of one seal (without votes) and its key — so anyone can check fair randomness or history.
    if (req.method === 'GET' && /^\/seal\/\d{1,12}$/.test(url.pathname)) {
      const h = Number(url.pathname.slice('/seal/'.length));
      const e = h >= 1 ? node.sealEntry(h - 1) : null;
      if (!e) return send(404, { error: 'no such seal yet' });
      const s = e.seal;
      return send(200, { h: s.h, key: sealKey(s), prev: s.prev, time: s.time, round: s.r, proposer: node.validatorName(s.proposer), xs: s.xs, next: Boolean(s.next), ...(mainnet()?.seal?.h === s.h ? { mainnetStart: true } : {}) });
    }

    // Service tokens: all, one (with the largest holders), tokens of an address. Fair randomness: record and result.
    if (route === 'GET /tokens') return send(200, { tokens: node.tokensView() });
    // Shared payments: list (?status=open&who=address) and one by id
    if (route === 'GET /splits') {
      const who = url.searchParams.get('who');
      return send(200, { splits: node.splitsView({ status: url.searchParams.get('status') || null, who: who ? (who.startsWith('@') ? node.addressOfNick(who.slice(1)) ?? who : who) : null, limit: Math.min(500, Number(url.searchParams.get('limit')) || 100) }) });
    }
    if (req.method === 'GET' && url.pathname.startsWith('/split/')) {
      const v = node.splitView(decodeURIComponent(url.pathname.slice('/split/'.length)));
      return v ? send(200, v) : send(404, { error: 'no such shared payment' });
    }
    // An account's launchpad and relay (open protocol): ids, state, current deposits
    if (req.method === 'GET' && url.pathname.startsWith('/pad/')) {
      const who = decodeURIComponent(url.pathname.slice('/pad/'.length));
      return send(200, node.padOf((who.startsWith('@') ? node.addressOfNick(who.slice(1)) ?? who : who)));
    }
    // Messenger: relays (anyone's, with a deposit) and an account's public messenger keys
    if (route === 'GET /relays') return send(200, { relays: node.relaysView() });
    if (req.method === 'GET' && url.pathname.startsWith('/msgkeys/')) {
      const who = decodeURIComponent(url.pathname.slice('/msgkeys/'.length));
      const address = who.startsWith('@') ? node.addressOfNick(who) : resolveAddress(who);
      if (!address) return send(404, { error: 'unknown address or nick' });
      const k = node.msgKeysOf(address);
      return k ? send(200, k) : send(404, { error: 'no messenger keys published' });
    }
    // Launchpad: GET /launches?service=&status=curve|pool&limit= · GET /launch/<id> · GET /launch-quote/<id>?op=buy|sell|swap&amount=&give=XPC|token
    if (route === 'GET /launches') {
      const sv = url.searchParams.get('service'), stt = url.searchParams.get('status');
      return send(200, { launches: node.curvesView({ service: /^[0-9a-f]{16}$/.test(sv ?? '') ? sv : null, status: ['curve', 'pool'].includes(stt) ? stt : null, limit: Math.min(500, Math.max(1, Number(url.searchParams.get('limit')) || 100)) }) });
    }
    if (req.method === 'GET' && /^\/launch\/[0-9a-f]{16}$/.test(url.pathname)) {
      const c = node.curveView(url.pathname.slice('/launch/'.length));
      return c ? send(200, c) : send(404, { error: 'not on the launchpad' });
    }
    if (req.method === 'GET' && /^\/launch-quote\/[0-9a-f]{16}$/.test(url.pathname)) {
      const op = url.searchParams.get('op'), amount = Number(url.searchParams.get('amount')), give = url.searchParams.get('give') === 'token' ? 'token' : 'XPC';
      if (!['buy', 'sell', 'swap'].includes(op) || !Number.isSafeInteger(amount) || amount < 1) return send(400, { error: 'op buy|sell|swap and a whole amount' });
      return send(200, { quote: node.launchQuote(url.pathname.slice('/launch-quote/'.length), { op, amount, give }) });
    }
    // Swap offers: GET /offers?status=open|filled|cancelled|all&asset=XPC|<token id>&who=x…&limit=100 · GET /offer/<id>
    if (route === 'GET /offers') {
      const st = url.searchParams.get('status') ?? 'open';
      const who = url.searchParams.get('who');
      const asset = url.searchParams.get('asset');
      const limit = Math.min(500, Math.max(1, Number(url.searchParams.get('limit') ?? 100) || 100));
      return send(200, { offers: node.offersView({ status: st === 'all' ? null : st, asset: asset || null, who: who && /^x[0-9a-f]{48}$/.test(who) ? who : null, limit }) });
    }
    if (req.method === 'GET' && url.pathname.startsWith('/offer/')) {
      const x = node.offerView(url.pathname.slice('/offer/'.length));
      return x ? send(200, x) : send(404, { error: 'no such offer' });
    }
    if (req.method === 'GET' && /^\/token\/[0-9a-f]{16}$/.test(url.pathname)) {
      const t = node.tokenView(url.pathname.slice('/token/'.length));
      return t ? send(200, t) : send(404, { error: 'no such token' });
    }
    if (req.method === 'GET' && url.pathname.startsWith('/tokens-of/')) {
      const who = decodeURIComponent(url.pathname.slice('/tokens-of/'.length));
      const address = who.startsWith('@') ? node.addressOfNick(who) : who;
      if (!/^x[0-9a-f]{48}$/.test(address ?? '')) return send(404, { error: 'an x… address or @nick' });
      return send(200, { address, tokens: node.tokensOf(address) });
    }
    if (req.method === 'GET' && /^\/rand\/[0-9a-f]{96}$/.test(url.pathname)) {
      const r = node.randView(url.pathname.slice('/rand/'.length));
      return r ? send(200, r) : send(404, { error: 'no such record' });
    }

    // Payments to an address: GET /payments/x…?memo=order%201842&limit=50 — a shop finds what the money came for.
    if (req.method === 'GET' && url.pathname.startsWith('/payments/')) {
      const who = decodeURIComponent(url.pathname.slice('/payments/'.length));
      const address = who.startsWith('@') ? node.addressOfNick(who) : who;
      if (!/^x[0-9a-f]{48}$/.test(address ?? '')) return send(404, { error: 'an x… address or @nick' });
      const memo = url.searchParams.has('memo') ? String(url.searchParams.get('memo')).slice(0, 140) : null;
      const limit = Math.max(1, Math.min(200, Number(url.searchParams.get('limit')) || 50));
      return send(200, { address, payments: node.paymentsTo(address, { memo, limit }) });
    }

    // Checkpoint for light clients (src/light.mjs): the last epoch-change seal.
    if (route === 'GET /checkpoint') return send(200, node.checkpoint());
    // Light wallets check finality themselves: one seal with its full certificate (votes with signatures),
    // and the epoch-change seals after a height (each names the next validator set) — so a wallet can walk the
    // validator sets forward from the checkpoint built into it, without downloading the history.
    if (req.method === 'GET' && /^\/cert\/\d{1,12}$/.test(url.pathname)) {
      const h = Number(url.pathname.slice('/cert/'.length));
      const e = h >= 1 ? node.sealEntry(h - 1) : null;
      return e ? send(200, { seal: e.seal, votes: e.votes }) : send(404, { error: 'no such seal yet' });
    }
    if (route === 'GET /epochs') {
      const after = Math.max(0, Number(url.searchParams.get('after')) || 0);
      const limit = Math.min(50, Math.max(1, Number(url.searchParams.get('limit')) || 50));
      const epochs = [];
      for (let i = after; i < node.seals.length && epochs.length < limit; i++) if (node.seals[i].seal.next !== null) epochs.push(node.sealEntry(i));
      return send(200, { epochs, height: node.seals.length, more: epochs.length === limit });
    }

    // The wallet needs only the end of the account line and where the tokens lie. It signs by itself.
    // Each unspent entry is marked: final — the tokens are already under a seal; otherwise — how long the undo window still lasts.
    if (req.method === 'GET' && url.pathname.startsWith('/account/')) {
      const who = decodeURIComponent(url.pathname.slice('/account/'.length));
      const address = who.startsWith('@') ? node.addressOfNick(who) : resolveAddress(who);
      if (!address) return send(404, { error: `no nick ${who} (or it is not sealed yet)` });
      const b = node.lattice.balance(address);
      const rewarded = node.rewardsByAddress().get(address) ?? 0;
      return send(200, { address, nick: node.nickOf(address), head: node.lattice.head(address), unspent: node.accountView(address), count: b.count, ranges: b.ranges, outgoing: node.pendingOf(address), rewarded, rank: node.rankOf(address) });
    }

    if (route === 'POST /faucet') {
      const { address } = await readBody(req, 10_000);
      const r = await faucet(address, clientIp(req));
      return send(r.code, r.body);
    }
    if (route === 'POST /x') {
      const r = node.receive(await readBody(req));
      return send(r.status === 'invalid' ? 400 : 200, r);
    }

    // Localhost tests only: submit a vote as if it came from a peer.
    if ((route === 'POST /debug/vote' || route === 'POST /offline') && !DEV) return send(403, { error: 'test network only' });
    if (route === 'POST /debug/vote') {
      node.consensus.injectVote(await readBody(req));
      return send(200, { ok: true, height: node.consensus.height, round: node.consensus.info().round });
    }

    if (route === 'POST /offline') {
      const { offline } = await readBody(req);
      node.setOnline(!offline);
      return send(200, { online: node.p2p.online });
    }

    return send(404, { error: 'no such path' });
  } catch (e) {
    return send(400, { error: e.message });
  }
}

// The port is taken: there is nothing to run. Later (too many open connections, say) the node goes on without it.
server.on('error', (e) => { console.error(`HTTP :${LISTEN_PORT} — ${e.message}`); if (!server.listening) process.exit(1); });
server.listen(LISTEN_PORT, PUBLIC ? '0.0.0.0' : '127.0.0.1', () => {
  if (PUBLIC) console.log(`public node on :${LISTEN_PORT}`);
  node.start();
  // The process's own memory, in the log: at start and every hour (a host's container figure may count the file cache too).
  const memLine = () => {
    const m = process.memoryUsage(), mb = (n) => Math.round(n / 1048576);
    node.log(`memory: process ${mb(m.rss)} MB · V8 heap ${mb(m.heapUsed)} of ${mb(m.heapTotal)} MB · outside the heap ${mb(m.external)} MB`);
  };
  setTimeout(memLine, 60_000).unref();
  setInterval(memLine, 3_600_000).unref();
  // Signed releases: every node fetches and passes them on to its peers (src/update.mjs);
  // only an installed package (it has build.json) installs them — a source checkout is never overwritten.
  const log = (m) => node.log(m);
  const install = currentBuild(ROOT) > 0;
  if (install) confirmWhenHealthy({ data: DATA, log, height: () => node.seals.length });
  // A local test network (rules.dev) neither fetches nor shares main-network releases.
  if (!DEV) startUpdater({ root: ROOT, data: DATA, log, beforeExit: () => node.saveNow(), node, install });
});
