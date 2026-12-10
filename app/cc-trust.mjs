// xchain console · trust: the wallet checks the nodes instead of believing the first one that answers.
//
//   network pin   every node must be on the expected network (mainnet id built in; a custom node list pins the first
//                 network it meets, in config.json). A node of another network is dropped for the session.
//   cross-check   balances, @nick → address and "is it final" are asked from every good node at once and compared.
//                 Nodes that disagree are named; a payment to a nick the nodes disagree about is refused.
//   receipts      every payment this wallet signs is written to ~/.xchain/receipts.jsonl; `check <id>` asks the
//                 nodes again later.
//   doctor        one screen that says what works and what does not: this copy, crypto, files, nodes, clock.
//
// Nodes cannot spend your coins (every transfer is signed here), but a dishonest or broken node could show wrong
// figures or a wrong address for a nick. This module is what makes that visible.

import { readFileSync, appendFileSync, existsSync, statSync, readdirSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { NICK_RE, isAddress } from '../sdk/xchain.mjs';

export const MAINNET = 'cdb6378914f47269c621504e51accb8fe8826d53985461f6152df8742568cab3e03a384619b17f7a9a38585e6ee93d1d';
const MAX_NODES = 6;          // asked at once
const HEIGHT_SLACK = 3;       // seals two healthy nodes may differ by
const PROBE_MS = 6000;

const host = (u) => String(u).replace(/^https?:\/\//, '');
const nick = (s) => String(s ?? '').trim().replace(/^@/, '').toLowerCase();

async function getJ(base, path, ms = PROBE_MS) {
  const t0 = performance.now();
  const r = await fetch(base + path, { signal: AbortSignal.timeout(ms) });
  const t1 = performance.now();
  const body = await r.json().catch(() => ({}));
  const date = Date.parse(r.headers.get('date') ?? '');
  return { status: r.status, ok: r.ok, body, ms: Math.round(t1 - t0), skew: Number.isFinite(date) ? date - (Date.now() - (t1 - t0) / 2) : null };
}

export function makeTrust({ nodes, cfg, saveCfg, home, isDefault }) {
  const bad = new Map();        // node → why it is not used this session
  let last = null;              // the last survey
  let lastAt = 0;

  // The network we expect: XCHAIN_NET, then the one pinned in config.json, then mainnet for the built-in node list.
  const expected = () => process.env.XCHAIN_NET || cfg().net || (isDefault() ? MAINNET : null);

  async function probe(n) {
    try {
      const r = await getJ(n, '/chain');
      if (!r.ok || typeof r.body.net !== 'string') return { n, ok: false, err: `HTTP ${r.status}`, ms: r.ms };
      const b = r.body;
      return { n, ok: true, ms: r.ms, skew: r.skew, net: b.net, height: b.height, commit: b.commit ?? null, protocol: b.protocol ?? null, build: b.build ?? null, test: Boolean(b.testnet || b.dev) };
    } catch (e) { return { n, ok: false, err: e.name === 'TimeoutError' ? 'no answer in 6 s' : e.message }; }
  }

  // Ask every node (up to MAX_NODES) at once; pin the network; mark the ones to avoid.
  async function survey({ fresh = false } = {}) {
    if (!fresh && last && Date.now() - lastAt < 30_000) return last;
    const list = nodes().slice(0, MAX_NODES);
    const rows = await Promise.all(list.map(probe));
    let exp = expected();
    if (!exp) {
      // first contact with a custom node list: pin the network most of them are on
      const votes = new Map();
      for (const r of rows) if (r.ok) votes.set(r.net, (votes.get(r.net) ?? 0) + 1);
      // mainnet wins whenever one node is on it; otherwise a clear majority; a tie pins nothing
      const ranked = [...votes].sort((a, b) => b[1] - a[1]);
      const top = votes.has(MAINNET) ? [MAINNET] : ranked.length === 1 || (ranked[0] && ranked[0][1] > ranked[1][1]) ? ranked[0] : null;
      if (top) { exp = top[0]; const c = cfg(); c.net = exp; saveCfg(c); }
    }
    for (const r of rows) {
      r.netOk = r.ok && (!exp || r.net === exp);
      if (r.ok && !r.netOk) bad.set(r.n, `another network (${r.net.slice(0, 8)}…)`);
    }
    const good = rows.filter((r) => r.netOk);
    const top = Math.max(0, ...good.map((r) => r.height));
    for (const r of good) r.behind = top - r.height > HEIGHT_SLACK ? top - r.height : 0;
    last = { expected: exp, rows, good, top, synced: good.filter((r) => !r.behind) };
    lastAt = Date.now();
    return last;
  }

  // Nodes to use: those not marked bad (wrong network). Unknown ones stay in the list (they may be down for now).
  const usable = () => nodes().filter((n) => !bad.has(n));

  // Ask a path from every good, synced node at once and group the answers by what matters (project).
  async function cross(path, project) {
    const s = await survey();
    const use = (s.synced.length ? s.synced : s.good).map((r) => r.n);
    if (!use.length) throw new Error('no node of this network answered');
    const answers = await Promise.all(use.map(async (n) => {
      try { const r = await getJ(n, path, 12_000); return { n, status: r.status, body: r.body }; } catch (e) { return { n, err: e.message }; }
    }));
    const groups = new Map();
    for (const a of answers) {
      if (a.err) continue;
      const v = project(a);
      const k = JSON.stringify(v);
      const g = groups.get(k) ?? { value: v, nodes: [] };
      g.nodes.push(a.n);
      groups.set(k, g);
    }
    const sorted = [...groups.values()].sort((a, b) => b.nodes.length - a.nodes.length);
    const asked = answers.filter((a) => !a.err).length;
    return { value: sorted[0]?.value, agree: sorted[0]?.nodes.length ?? 0, asked, total: use.length, split: sorted.length > 1, groups: sorted, failed: answers.filter((a) => a.err).map((a) => a.n) };
  }

  const verdict = (c) => (c.asked <= 1 ? `1 node${c.total > 1 ? `, ${c.total - c.asked} silent` : ''} · add another to cross-check` : c.split ? `NODES DISAGREE: ${c.groups.map((g) => `${g.nodes.map(host).join(', ')}`).join(' vs ')}` : `${c.agree}/${c.asked} nodes agree`);

  // @nick → address, the same on every node, or an error. An x… address is returned as it is.
  async function resolve(who) {
    const s = String(who ?? '').trim();
    if (isAddress(s)) return { address: s, note: 'address' };
    const n = nick(s);
    if (!NICK_RE.test(n)) throw new Error('recipient must be @nick or an x… address');
    const c = await cross(`/nick/${encodeURIComponent(n)}`, (a) => (a.status === 404 ? null : a.body.address ?? null));
    if (c.split) throw new Error(`nodes give different addresses for @${n} — not sending. ${verdict(c)}`);
    if (!c.value) throw new Error(`@${n} does not exist`);
    return { address: c.value, note: verdict(c) };
  }

  // The account as most nodes see it, with how many agree (compared on the unspent set, not on timing details).
  async function account(addr) {
    const c = await cross(`/account/${addr}`, (a) => (a.body.unspent ?? []).map((u) => [u.parent, u.ranges, Boolean(u.final), u.lock ?? null]).sort((x, y) => (x[0] < y[0] ? -1 : 1)));
    return { ...c, note: verdict(c) };
  }

  // Is this action final, and on how many nodes?
  async function final(id) {
    const c = await cross(`/x/${id}`, (a) => (a.status === 404 ? { state: 'unknown' } : { state: a.body.state, h: a.body.h ?? null }));
    const fin = c.groups.filter((g) => g.value.state === 'final').reduce((n, g) => n + g.nodes.length, 0);
    return { ...c, fin, note: c.asked <= 1 ? `final on 1 node · add another to cross-check` : `final on ${fin}/${c.asked} nodes` };
  }

  // ---- receipts ----
  const RECEIPTS = join(home, 'receipts.jsonl');
  function receipt(r) { try { mkdirSync(home, { recursive: true }); appendFileSync(RECEIPTS, JSON.stringify({ time: Date.now(), ...r }) + '\n'); } catch { /* read-only disk: the payment still went */ } }
  function receipts(addr = null) {
    if (!existsSync(RECEIPTS)) return [];
    return readFileSync(RECEIPTS, 'utf8').split('\n').filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter((r) => r && (!addr || r.from === addr));
  }

  return { expected, survey, usable, cross, resolve, account, final, receipt, receipts, bad, verdict, host };
}

// ---- doctor: what works and what does not ----
export async function doctor({ trust, out, K, pad, version, releasePub, home, cfg, selfTest, chainLine }) {
  const ok = (s) => `  ${K.green('✓')} ${s}`, no = (s) => `  ${K.red('✗')} ${s}`, warn = (s) => `  ${K.yellow('!')} ${s}`;
  let problems = 0;
  const P = (s) => { problems++; out(no(s)); };
  out(K.b(`xchain ${version} · doctor`));
  out('');
  out(K.b('THIS COPY'));
  out(releasePub ? ok(`release key built in · check a copy with: xchain verify xchain.mjs xchain-cli.json`) : warn('source checkout: no release key built in (fine for development)'));
  out(ok(`Node.js ${process.versions.node} on ${process.platform}`));
  try { out(ok(`crypto self-test: ${await selfTest()}`)); } catch (e) { P(`crypto self-test: ${e.message} — do not use this copy`); }

  out('');
  out(K.b('FILES'));
  const c = cfg();
  out(ok(`home ${home}`));
  for (const w of c.wallets ?? []) {
    const f = join(home, 'wallets', `${w.name}.json`);
    if (!existsSync(f)) { P(`wallet ${w.name}: file missing (${f})`); continue; }
    let blob = null;
    try { blob = JSON.parse(readFileSync(f, 'utf8')); } catch { P(`wallet ${w.name}: the file is damaged`); continue; }
    const mode = process.platform === 'win32' ? null : statSync(f).mode & 0o777;
    const note = mode !== null && mode & 0o077 ? K.yellow(` · readable by others (chmod 600 ${f})`) : '';
    if (mode !== null && mode & 0o077) problems++;
    out(ok(`wallet ${w.name} · ${w.address.slice(0, 10)}… · encrypted${blob?.kdf ? ` (${blob.kdf})` : ''}${note}`));
  }
  if (!(c.wallets ?? []).length) out(warn('no wallet on this computer yet'));
  const extra = existsSync(join(home, 'wallets')) ? readdirSync(join(home, 'wallets')).filter((f) => f.endsWith('.json') && !(c.wallets ?? []).some((w) => `${w.name}.json` === f)) : [];
  if (extra.length) out(warn(`wallet files not in the list: ${extra.join(', ')}`));
  out(K.soft('    your 24 words on paper are the only backup — keep them offline'));

  out('');
  out(K.b('NETWORK'));
  const s = await trust.survey({ fresh: true });
  const exp = s.expected;
  out(exp ? ok(`pinned network ${exp.slice(0, 16)}…${exp === MAINNET ? ' (mainnet)' : ''}`) : warn('no network pinned yet (no node answered)'));
  const w = Math.max(20, ...s.rows.map((r) => trust.host(r.n).length));
  for (const r of s.rows) {
    const name = pad(trust.host(r.n), w);
    if (!r.ok) { out(no(`${name}  ${r.err}`)); continue; }
    if (!r.netOk) { P(`${name}  ANOTHER NETWORK ${r.net.slice(0, 12)}… — not used`); continue; }
    const lag = r.behind ? K.yellow(` · ${r.behind} seals behind`) : '';
    out(ok(`${name}  seal #${r.height.toLocaleString('en-US')} · ${r.ms} ms · code ${r.commit ?? '?'} · protocol ${r.protocol ?? '?'}${lag}`));
  }
  if (!s.good.length) P('no node of this network answered — the wallet cannot see the chain now');
  else if (s.good.length === 1) out(warn('only one node: figures cannot be cross-checked · add another: xchain node add https://…'));
  else out(ok(`${s.synced.length}/${s.good.length} nodes in sync`));

  if (s.good.length && chainLine) { const l = await chainLine(); out(l); if (l.includes('✗')) problems++; }
  const skews = s.good.map((r) => r.skew).filter((x) => x !== null);
  if (skews.length) {
    const sk = skews.sort((a, b) => a - b)[Math.floor(skews.length / 2)];
    const abs = Math.abs(sk) / 1000;
    if (abs > 120) P(`clock is ${abs.toFixed(0)} s ${sk > 0 ? 'behind' : 'ahead of'} the network — undo windows and deadlines will be off; fix the system time`);
    else out(ok(`clock within ${Math.max(1, Math.round(abs))} s of the network`));
  }

  out('');
  out(problems ? K.red(`${problems} problem${problems === 1 ? '' : 's'} found`) : K.green('all checks passed'));
  return problems;
}
