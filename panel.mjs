// xchain · test network panel: a live chain schematic + a test menu.
//
//   node panel.mjs            → http://127.0.0.1:9190
//
// The page (panel.html) reads the node state itself (http://127.0.0.1:9101…9105).
// Menu actions are run by THIS server: it starts the same commands as in the terminal (node cli.mjs …)
// and shows their output. Only actions from the list, only checked fields, only 127.0.0.1 — no «arbitrary command».

import http from 'node:http';
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { Challenges, verifyLogin, issueSession, readSession } from './sdk/server.mjs';
import { ROOT, allNames, listValidatorKeys, loadConfig } from './src/common.mjs';
import { hashReserved } from './src/nick.mjs';

const PORT = 9190; // 9100 is often taken (e.g. by Logitech G Hub)
const LOCAL_HOST = /^(127\.0\.0\.1|localhost)(:\d+)?$/;
const LOCAL_ORIGIN = /^http:\/\/(127\.0\.0\.1|localhost):9190$/;

// ───────────── field checks ─────────────

const bad = (m) => { throw new Error(m); };
const NAME = /^[a-z0-9_-]{1,32}$/i;
const WHO = (v) => (typeof v === 'string' && (NAME.test(v) || /^@?[a-z0-9_]{1,32}$/.test(v) || /^x[0-9a-f]{48}$/.test(v)) ? v.replace(/^@/, '') : bad('to: a wallet, @nick or address'));
const WALLET = (v) => (typeof v === 'string' && NAME.test(v) ? v : bad('wallet: Latin letters, digits'));
const AMOUNT = (v) => (typeof v === 'string' && /^\d{1,9}([.,]\d{1,3})?$/.test(v.trim()) ? v.trim() : bad('amount in XPC, e.g. 2.5'));
const INT = (lo, hi) => (v) => { const n = Number(v); return Number.isInteger(n) && n >= lo && n <= hi ? String(n) : bad(`a number from ${lo} to ${hi}`); };
const NICK = (v) => (typeof v === 'string' && /^@?[a-z0-9_]{1,32}$/i.test(v.trim()) ? v.trim().replace(/^@/, '').toLowerCase() : bad('nick: a–z, 0–9, _'));
const TEXT = (max) => (v) => (typeof v === 'string' && v.length <= max && !/[\u0000-\u001f]/.test(v) ? v : bad(`text up to ${max} characters`));
const HEXP = (v) => (typeof v === 'string' && /^[0-9a-f]{4,96}$/.test(v) ? v : bad('start of the proposal z (hex)'));
const CHOICE = (v) => (['yes', 'no', 'abstain'].includes(v) ? v : bad('yes, no or abstain'));
const LIST = (v) => (typeof v === 'string' && /^[a-z0-9_,-]{1,200}$/i.test(v) ? v : bad('a comma-separated list'));
const SETS = (v) => (typeof v === 'string' && /^[a-zA-Z]+=[0-9.]+[smhd]?(,[a-zA-Z]+=[0-9.]+[smhd]?)*$/.test(v) ? v : bad('changes like nickFee=2,epochMs=3h'));
const opt = (f) => (v) => (v === undefined || v === '' ? null : f(v));

// Action → arguments for node cli.mjs. Each field goes through its own check.
const ACTIONS = {
  send: (f) => ['send', WALLET(f.from), WHO(f.to), AMOUNT(f.amount), '--hold', INT(0, 3600)(f.hold ?? 0)],
  undo: (f) => ['undo', WALLET(f.who)],
  pending: (f) => ['pending', WALLET(f.who)],
  'nick-claim': (f) => ['nick', 'claim', WALLET(f.who), NICK(f.nick)],
  whois: (f) => ['whois', WHO(f.who)],
  stake: (f) => ['stake', WALLET(f.who), WALLET(f.validator), AMOUNT(f.amount)],
  unstake: (f) => ['unstake', WALLET(f.who), AMOUNT(f.amount)],
  profile: (f) => {
    const a = ['profile', WALLET(f.who)];
    const name = opt(TEXT(64))(f.name); if (name !== null) a.push('--name', name);
    const bio = opt(TEXT(280))(f.bio); if (bio !== null) a.push('--bio', bio);
    const c = opt(INT(0, 50))(f.commission); if (c !== null) a.push('--commission', c);
    return a;
  },
  'guard-set': (f) => {
    const a = ['guard', 'set', WALLET(f.who)];
    const g = opt(LIST)(f.guardians); if (g !== null) a.push('--guardians', g);
    const t = opt(INT(1, 5))(f.threshold); if (t !== null) a.push('--threshold', t);
    const l = opt(AMOUNT)(f.limit); if (l !== null) a.push('--limit', l);
    const co = opt(WALLET)(f.co); if (co !== null) a.push('--co', co);
    return a;
  },
  'guard-show': (f) => ['guard', 'show', WALLET(f.who)],
  'gov-propose': (f) => {
    const a = ['gov', 'propose', WALLET(f.who), '--title', TEXT(140)(f.title || 'Proposal')];
    const s = opt(SETS)(f.set); if (s !== null) a.push('--set', s);
    const v = opt(INT(2, 99))(f.version); if (v !== null) a.push('--version', v);
    return a;
  },
  'gov-vote': (f) => ['gov', 'vote', WALLET(f.who), HEXP(f.z), CHOICE(f.choice)],
  'gov-list': () => ['gov', 'list'],
  offline: (f) => ['offline', INT(1, 9)(f.node)],
  online: (f) => ['online', INT(1, 9)(f.node)],
  validators: () => ['validators'],
  wallets: () => ['wallets'],
  status: () => ['status'],
  work: () => ['work'],
  'new-wallet': (f) => ['new-wallet', WALLET(f.name)],
};
// Ready test scenarios (no fields).
const TESTS = ['double-spend', 'orphan-test', 'undo-test', 'nick-test', 'nick-flood-test', 'stake-test', 'slash-test', 'guard-test', 'gov-test', 'spam-test', 'audit-test'];
for (const t of TESTS) ACTIONS[t] = () => [t];

// ───────────── running commands ─────────────

const faucetGiven = new Set();
const AUTH_DOMAIN = '127.0.0.1:9190';
const challenges = new Challenges({ domain: AUTH_DOMAIN });
const SESSION_SECRET = randomBytes(32); // new on every panel start — this is only a demo
const jobs = new Map(); // id → { id, title, args, out, done, code, started }
let nextId = 1;
const ANSI = /\x1b\[[0-9;]*m/g;

function run(action, fields) {
  const build = ACTIONS[action];
  if (!build) bad('unknown action');
  const args = build(fields ?? {});
  const id = nextId++;
  const job = { id, action, args, out: '', done: false, code: null, started: Date.now() };
  jobs.set(id, job);
  if (jobs.size > 30) jobs.delete(jobs.keys().next().value);
  const p = spawn(process.execPath, [join(ROOT, 'cli.mjs'), ...args], { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
  const add = (d) => { job.out += d.toString('utf8').replace(ANSI, ''); if (job.out.length > 200_000) job.out = job.out.slice(-200_000); };
  p.stdout.on('data', add);
  p.stderr.on('data', add);
  p.on('close', (code) => { job.done = true; job.code = code; });
  p.on('error', (e) => { job.out += `\n${e.message}`; job.done = true; job.code = -1; });
  return job;
}

// ───────────── HTTP ─────────────

function body(req, limit = 20_000) {
  return new Promise((resolve, reject) => {
    let s = '';
    req.on('data', (c) => { s += c; if (s.length > limit) { reject(new Error('request too large')); req.destroy(); } });
    req.on('end', () => { try { resolve(s ? JSON.parse(s) : {}); } catch { reject(new Error('bad JSON')); } });
  });
}

const server = http.createServer(async (req, res) => {
  const send = (code, data, type = 'application/json; charset=utf-8') => {
    res.writeHead(code, { 'content-type': type, 'cache-control': 'no-store' });
    res.end(typeof data === 'string' ? data : JSON.stringify(data));
  };
  if (!LOCAL_HOST.test(req.headers.host ?? '')) return send(403, { error: '127.0.0.1 only' });
  if (req.headers.origin !== undefined && !LOCAL_ORIGIN.test(req.headers.origin)) return send(403, { error: 'foreign site' });
  const url = new URL(req.url, 'http://127.0.0.1');
  try {
    if (req.method === 'GET' && url.pathname === '/') return send(200, readFileSync(join(ROOT, 'panel.html'), 'utf8'), 'text/html; charset=utf-8');
    // The big schematic of the whole chain (private, on this PC only).
    if (req.method === 'GET' && url.pathname === '/map') return send(200, readFileSync(join(ROOT, 'chainmap.html'), 'utf8'), 'text/html; charset=utf-8');
    // Sign-up and wallet in the browser (web/). The secret never leaves the browser — the panel only serves files.
    if (req.method === 'GET' && url.pathname === '/wallet') return send(200, readFileSync(join(ROOT, 'web', 'wallet.html'), 'utf8'), 'text/html; charset=utf-8');
    if (req.method === 'GET' && /^\/sdk\/(xcrypto|xchain)\.mjs$/.test(url.pathname)) return send(200, readFileSync(join(ROOT, 'sdk', url.pathname.slice(5)), 'utf8'), 'text/javascript; charset=utf-8');
    // Example site on the SDK + a «sign in with the chain» demo (sdk/server.mjs).
    if (req.method === 'GET' && url.pathname === '/example') return send(200, readFileSync(join(ROOT, 'sdk', 'example.html'), 'utf8'), 'text/html; charset=utf-8');
    if (req.method === 'GET' && url.pathname === '/api/auth/challenge') return send(200, challenges.create());
    if (req.method === 'POST' && url.pathname === '/api/auth/login') {
      const { proof } = await body(req, 40_000);
      if (!challenges.consume(proof?.nonce)) return send(401, { error: 'UNKNOWN_OR_USED_CHALLENGE' });
      const v = verifyLogin(proof, { domain: AUTH_DOMAIN });
      if (!v.ok) return send(401, { error: v.error });
      res.setHeader('set-cookie', `xs=${issueSession(v.address, SESSION_SECRET)}; HttpOnly; SameSite=Strict; Path=/`);
      return send(200, { address: v.address });
    }
    if (req.method === 'GET' && url.pathname === '/api/auth/me') {
      const tok = /(?:^|;\s*)xs=([^;]+)/.exec(req.headers.cookie ?? '')?.[1];
      const s = readSession(tok, SESSION_SECRET);
      return s ? send(200, s) : send(401, { error: 'NOT_SIGNED_IN' });
    }
    if (req.method === 'POST' && url.pathname === '/api/auth/logout') { res.setHeader('set-cookie', 'xs=; Max-Age=0; Path=/'); return send(200, { ok: true }); }
    if (req.method === 'GET' && url.pathname === '/api/wallet-config') {
      const cfg = loadConfig();
      return send(200, {
        net: cfg.genesis.z, work: cfg.work, feeAddress: cfg.feeAddress ?? cfg.genesis.to, nickWork: cfg.nickWork ?? null,
        reserved: hashReserved(cfg.reservedNicks ?? []), dev: Boolean(cfg.rules?.dev), nodes: [1, 2, 3, 4, 5].map((k) => `http://127.0.0.1:${9100 + k}`),
      });
    }
    // Test faucet: 2 XPC from user1 — only in a test network, once per address.
    if (req.method === 'POST' && url.pathname === '/api/faucet') {
      if (!loadConfig().rules?.dev) return send(403, { error: 'the faucet exists only in a test network' });
      const { address } = await body(req);
      if (!/^x[0-9a-f]{48}$/.test(address ?? '')) bad('address x…');
      if (faucetGiven.has(address)) bad('this address already got test XPC');
      faucetGiven.add(address);
      const job = run('send', { from: 'user1', to: address, amount: '2', hold: 0 });
      return send(200, { id: job.id });
    }
    if (req.method === 'GET' && url.pathname === '/api/info') {
      const cfg = loadConfig();
      return send(200, {
        wallets: allNames().map((w) => ({ name: w.name, address: w.address })),
        validators: listValidatorKeys().map((v) => v.name),
        tests: TESTS,
        dev: Boolean(cfg.rules?.dev),
        net: cfg.genesis.z.slice(0, 12),
      });
    }
    if (req.method === 'POST' && url.pathname === '/api/run') {
      const { action, fields } = await body(req);
      const job = run(action, fields);
      return send(200, { id: job.id, args: job.args });
    }
    if (req.method === 'GET' && url.pathname.startsWith('/api/job/')) {
      const job = jobs.get(Number(url.pathname.slice('/api/job/'.length)));
      if (!job) return send(404, { error: 'no such action' });
      return send(200, { id: job.id, args: job.args, out: job.out, done: job.done, code: job.code, ms: Date.now() - job.started });
    }
    return send(404, { error: 'no such path' });
  } catch (e) {
    return send(400, { error: e.message });
  }
});

server.on('error', (e) => { console.error(`panel :${PORT} — ${e.message}`); process.exit(1); });
server.listen(PORT, '127.0.0.1', () => console.log(`panel: http://127.0.0.1:${PORT}`));
