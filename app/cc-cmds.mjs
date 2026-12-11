// xchain console · every chain feature as a command (stake, vote, deals, offers, tokens, launchpad, guardians,
// profile, invoices, fair random, explorer). app/xchain.mjs owns the basics (balance, send, split, msg…) and
// hands anything else to run() here. --json on any command prints the raw answer (for scripts and bots).

import { readFileSync, writeFileSync } from 'node:fs';
import { formatXPC, parseXPC, makeInvoice, parseInvoice, makeSecret, makeSwapSecret, sha256Hex } from '../sdk/xchain.mjs';
import { addressOf } from '../sdk/xcrypto.mjs';
import { parseRequest, requestProblem, describeNeeds, checkNeeds, deliverProof } from '../sdk/login.mjs';

export const HELP2 = [
  ['', 'STAKE & VALIDATORS'],
  ['validators', 'who seals blocks now, weights, commission, the next set'],
  ['stake <validator> <xpc> | stake list', 'lock XPC on a validator (still yours) · your stake'],
  ['unstake <xpc> [--from <validator>]', 'unlock; it matures for the unbonding time'],
  ['', 'GOVERNANCE'],
  ['gov list | gov show <id> | gov params', 'proposals, tallies, what can be changed'],
  ['gov propose "<title>" [--set capPct=30,epochMs=6h] [--version 4]', 'propose a change (needs stake)'],
  ['gov vote <id> yes|no|abstain', 'vote with your stake (the last vote counts)'],
  ['', 'DEALS (ESCROW)'],
  ['deal open <seller> <xpc> [--arbiter @a] [--time 7d] [--quiet 3d] [--memo "…"]', 'pay into a held deal'],
  ['deal ship|dispute <id> [note] · deal release|refund|claim <id>', 'move a deal on'],
  ['deal list | deal show <id>', 'your deals'],
  ['', 'HASH LOCKS (ATOMIC SWAPS) · protocol 4'],
  ['htlc lock <to> <xpc> [--hash <sha256>] [--time 24h] [--memo "…"]', 'lock XPC under a hash; no --hash makes a secret for you'],
  ['htlc unlock <id> <secret> | htlc show <id> | htlc list', 'take it with the secret · back to you after the time'],
  ['htlc hash <secret>', 'SHA-256 of a secret (the same as on BTC / ETH)'],
  ['', 'SUBSCRIPTIONS & SCHEDULED PAYMENTS · protocol 4'],
  ['sub new <to> <xpc> --every 30d [--times 12] [--memo "…"]', 'let <to> take <xpc> once each period'],
  ['sub collect <id> | sub cancel <id> | sub list | sub show <id>', 'recipient takes the period · either side ends it'],
  ['later <to> <xpc> --in 3d | --at 2027-01-01T10:00 [--memo "…"]', 'XPC leave now, arrive at that time'],
  ['later list | later recall <id>', 'your scheduled payments · call one back in time'],
  ['', 'VAULTS (MULTISIG) · protocol 4'],
  ['vault new "<name>" --members @a,@b [--threshold 2]', 'a shared account: M of N members must approve'],
  ['vault deposit <id> <xpc> | vault spend <id> <to> <xpc> [--memo "…"]', 'put XPC in · propose a payment'],
  ['vault approve <payment> | vault revoke <payment> | vault list | vault show <id>', 'sign, withdraw, look'],
  ['', 'OFFERS (P2P SWAP)'],
  ['offer new <give> <amount> <want> <amount> [--to @x] [--days 7]', 'asset = XPC or a token id'],
  ['offer list [--asset <id>] [--mine] | offer show|take|cancel <id>', 'the order book'],
  ['', 'TOKENS & LAUNCHPAD'],
  ['token list | token all | token info <id>', 'your tokens · every token · one token'],
  ['token create <SYM> "<name>" --supply N [--decimals 0-8] [--max N] [--mintable]', 'issue a token (refundable deposit)'],
  ['token send <id> <to> <n> | mint <id> <to> <n> | burn <id> <n> | freeze <id> | retire <id>', 'manage a token'],
  ['launch list | launch show <id> | launch quote <id> buy|sell|swap <n> [--give XPC|token]', 'tokens on bonding curves'],
  ['launch new <pad> <SYM> "<name>" [--about "…"] [--buy xpc]', 'launch on a launchpad (@owner or pad id)'],
  ['launch buy <id> <xpc> | sell <id> <n> | swap <id> XPC|token <n> [--slip 2]', 'trade (default slippage 2 %)'],
  ['pad show [who] | pad open [--fee 1] [--author 30] | pad close', 'your own launchpad'],
  ['', 'SAFETY'],
  ['guard show [who] | guard set --guardians @a,@b [--threshold 2] [--limit 100|none] | guard off', 'guardians and a daily limit'],
  ['recover start <account> <new-address> <file> | recover sign <file> | recover send <file> | recover cancel', 'recovery by guardians'],
  ['', 'PROFILE, PAYMENTS, RANDOM'],
  ['profile [who] | profile set [--name "…"] [--bio "…"] [--commission 10]', 'public profile'],
  ['invoice new <xpc> [--memo "…"] [--label "…"] [--expires 1h] | invoice pay <link>', 'payment links (signed)'],
  ['rand commit [--note "…"] | rand reveal <id> <secret> | rand show <id>', 'provably fair random numbers'],
  ['', 'SIGN IN WITH XCHAIN'],
  ['login <code or link>', 'sign in to a site with this account (the site shows the code)'],
  ['', 'EXPLORER'],
  ['account <who> | tx <id> | seal <n> | recent | stats | watch [seconds]', 'look at anything on the chain'],
];
export const CMDS2 = ['validators', 'stake', 'unstake', 'gov', 'deal', 'htlc', 'vault', 'sub', 'later', 'offer', 'launch', 'pad', 'guard', 'recover', 'profile', 'invoice', 'rand', 'login', 'account', 'tx', 'seal', 'recent', 'stats', 'watch'];
export const SUB2 = {
  stake: ['list'], gov: ['list', 'show', 'params', 'propose', 'vote'], deal: ['open', 'ship', 'dispute', 'release', 'refund', 'claim', 'list', 'show'],
  htlc: ['lock', 'unlock', 'show', 'list', 'hash'], vault: ['new', 'deposit', 'spend', 'approve', 'revoke', 'list', 'show'], sub: ['new', 'collect', 'cancel', 'list', 'show'], later: ['list', 'recall'],
  offer: ['new', 'list', 'show', 'take', 'cancel'], token: ['list', 'all', 'info', 'create', 'send', 'mint', 'burn', 'freeze', 'retire'],
  launch: ['list', 'show', 'quote', 'new', 'buy', 'sell', 'swap'], pad: ['show', 'open', 'close'], guard: ['show', 'set', 'off'],
  recover: ['start', 'sign', 'send', 'cancel'], profile: ['set'], invoice: ['new', 'pay'], rand: ['commit', 'reveal', 'show'],
};
// commands that only read: they work without opening a wallet (xchain validators, xchain tx <id> …)
export function isReadOnly(cmd, rest, o = {}) {
  const sub = rest[0];
  if (['validators', 'account', 'tx', 'seal', 'recent', 'stats', 'watch'].includes(cmd)) return true;
  if (cmd === 'gov') return !sub || ['list', 'show', 'params'].includes(sub);
  if (cmd === 'offer') return sub === 'show' || ((!sub || sub === 'list') && !o.mine);
  if (cmd === 'token') return sub === 'all' || sub === 'info';
  if (cmd === 'launch') return !sub || ['list', 'show', 'quote'].includes(sub);
  if (cmd === 'pad' || cmd === 'guard') return (!sub || sub === 'show') && Boolean(rest[1]);
  if (cmd === 'profile') return Boolean(sub) && sub !== 'set';
  if (cmd === 'rand') return sub === 'show';
  const fullId = /^[0-9a-f]{96}$/.test(rest[1] ?? '');
  if (cmd === 'htlc') return (sub === 'show' && fullId) || sub === 'hash';
  if (cmd === 'vault' || cmd === 'sub') return sub === 'show' && fullId;
  return false;
}

const SEC = 1e3;
const xpc = (u) => formatXPC(u, { ticker: false });
const evt = (x, shortA) => `${(x.kind ?? '').padEnd(9)} ${x.amount != null ? (formatXPC(x.amount, { ticker: false }) + ' XPC').padStart(16) : ''.padStart(16)}  ${x.fromNick ? '@' + x.fromNick : shortA(x.from)}${x.to && x.to !== x.from ? ` → ${x.toNick ? '@' + x.toNick : shortA(x.to)}` : ''}${x.memo ? ` · ${x.memo}` : ''}`;
const day = (t) => (t ? new Date(t).toISOString().slice(0, 16).replace('T', ' ') : '—');

export function extraCommands(c) {
  // c: { chain(), acct(), out, K, work, sealed, pad, padL, parseDur, fmtDur, shortA, json }
  const { out, K, pad, padL, shortA } = c;
  const need = (v, what) => { if (v === undefined || v === null || v === '' || v === true) throw new Error(`missing ${what} — see help`); return v; };
  const toUnits = (s) => { let u; try { u = parseXPC(String(s).replace(/xpc$/i, '').trim()); } catch { u = null; } if (!u || u < 1) throw new Error(`«${s}» is not an XPC amount`); return u; };
  const show = (o, fn) => { if (c.json()) out(JSON.stringify(o, null, 1)); else fn(o); };
  const nm = (nick, a) => (nick ? '@' + nick : shortA(a));
  const act = async (label, fn) => { const r = await c.work(label, fn); if (c.json()) out(JSON.stringify(r)); return r; };
  const done = async (label, fn, after) => { const r = await act(label, fn); if (!c.json()) { out(`  id ${r.id}`); await c.sealed(r.id); } if (after && !c.json()) after(r); return r; };
  const kv = (rows) => { const w = Math.max(...rows.filter(Boolean).map(([k]) => k.length)); for (const r of rows) if (r) out(`  ${K.soft(pad(r[0], w))}  ${r[1]}`); };
  const dur = (s, what, min, max) => { const ms = c.parseDur(s); if (ms === null || ms < min || ms > max) throw new Error(`${what}: from ${c.fmtDur(min)} to ${c.fmtDur(max)} (30m, 6h, 7d)`); return ms; };
  // an id the user shortened: find the full one among candidates
  const full = (id, ids, what) => { const s = String(need(id, `<${what} id>`)).toLowerCase(); const hit = ids.filter((x) => x.startsWith(s)); if (hit.length === 1) return hit[0]; if (hit.length > 1) throw new Error(`«${s}» fits ${hit.length} ${what}s — give more characters`); return s; };
  // token amounts: «1.5» with the token's decimals → integer units
  const decimalsOf = async (id) => (await c.chain().tokenInfo(id)).decimals ?? 0;
  const tokUnits = (s, d) => { const m = String(s).trim().match(/^(\d+)(?:\.(\d+))?$/); if (!m || (m[2] ?? '').length > d) throw new Error(`«${s}»: a number with up to ${d} decimals`); const v = Number(m[1] + (m[2] ?? '').padEnd(d, '0')); if (!Number.isSafeInteger(v) || v < 1) throw new Error(`«${s}»: too big or zero`); return v; };
  const tokFmt = (v, d) => (d ? (v / 10 ** d).toLocaleString('en-US', { maximumFractionDigits: d }) : v.toLocaleString('en-US'));
  const assetAmount = async (asset, s) => (asset === 'XPC' ? toUnits(s) : tokUnits(s, await decimalsOf(asset)));
  const assetFmt = async (asset, v) => (asset === 'XPC' ? `${xpc(v)} XPC` : `${tokFmt(v, await decimalsOf(asset).catch(() => 0))} ${(await c.chain().tokenInfo(asset).catch(() => null))?.symbol ?? asset.slice(0, 8)}`);
  const asset = (s) => { const a = String(need(s, '<asset>')); if (/^xpc$/i.test(a)) return 'XPC'; if (/^[0-9a-f]{16}$/.test(a)) return a; throw new Error(`«${a}»: XPC or a 16-character token id (token all)`); };
  const findToken = async (s) => { const a = String(need(s, '<token id or symbol>')); if (/^[0-9a-f]{16}$/.test(a)) return a; const t = (await c.chain().tokens()).filter((x) => x.symbol === a.toUpperCase()); if (t.length === 1) return t[0].id; throw new Error(t.length ? `${a} is on several launchpads — use the id` : `no token ${a}`); };

  async function stakeCmds(cmd, rest, o) {
    const ch = c.chain();
    if (cmd === 'validators') {
      return show(await ch.validators(), (v) => {
        const total = v.set.reduce((n, x) => n + x.weight, 0) || 1;
        out(`  epoch ${v.epoch} · next in ${c.fmtDur(v.epochLeftMs)} · min stake ${xpc(v.minStake)} XPC · unbonding ${v.rules.unbond} · slash ${v.rules.slashPct}%`);
        for (const x of v.set) out(`  ${K.acc(pad(x.name, 26))} ${padL(xpc(x.weight), 16)} XPC ${padL((100 * x.weight / total).toFixed(1) + '%', 7)}  commission ${x.commission ?? '—'}%  missed ${x.misses}/${x.turns}`);
        const next = v.preview.map((x) => x.name).join(', ');
        if (next) out(K.soft(`  next epoch: ${next}`));
        if (v.jailed?.length) out(K.soft(`  jailed: ${v.jailed.map((j) => `${j.name} until ${day(j.until)}`).join(', ')}`));
      });
    }
    if (cmd === 'stake' && rest[0] === 'list') {
      const raw = (await ch.account(c.acct().address)).raw;
      const v = await ch.validators();
      const names = new Map([...(v.set ?? []), ...(v.keys ?? [])].filter((k) => k?.pub).map((k) => [k.pub, k.name]));
      const by = new Map(); let maturing = 0;
      for (const u of raw.unspent ?? []) { const n = u.ranges.reduce((s, [a, b]) => s + b - a + 1, 0); if (u.lock) by.set(u.lock, (by.get(u.lock) ?? 0) + n); else if (u.maturing) maturing += n; }
      const rows = [...by].map(([pub, n]) => ({ validator: names.get(pub) ?? addressOf(pub), units: n }));
      return show({ staked: rows, maturing }, () => {
        if (!rows.length) out(K.soft('  nothing staked'));
        for (const r of rows) out(`  ${pad(r.validator, 20)} ${padL(xpc(r.units), 14)} XPC`);
        if (maturing) out(K.soft(`  unlocking (maturing): ${xpc(maturing)} XPC`));
      });
    }
    if (cmd === 'stake') {
      const v = need(rest[0], '<validator>'), u = toUnits(need(rest[1], '<xpc>'));
      return done(`stake ${xpc(u)} on ${v}`, (p) => ch.stake(c.acct(), v, u, { onProgress: p }), () => out(K.soft('  counts from the next epoch')));
    }
    if (cmd === 'unstake') {
      const u = toUnits(need(rest[0], '<xpc>'));
      const v = await ch.validators();
      return done(`unstake ${xpc(u)}`, (p) => ch.unstake(c.acct(), u, { validator: typeof o.from === 'string' ? o.from : null, onProgress: p }), () => out(K.soft(`  sendable after ${v.rules.unbond} of unbonding`)));
    }
  }

  async function govCmds(rest, o) {
    const ch = c.chain(), sub = rest[0] ?? 'list';
    const g = await ch.gov();
    const pid = () => full(rest[1], g.proposals.map((p) => p.z), 'proposal');
    if (sub === 'list') return show(g, () => {
      out(`  protocol ${g.protocol} · network version ${g.netVersion}${g.outdated ? K.yellow(' · this node is OUTDATED') : ''} · quorum ${g.rules.quorumPct}% · pass > ${g.rules.passFrac[0]}/${g.rules.passFrac[1]}`);
      if (!g.proposals.length) out(K.soft('  no proposals'));
      for (const p of g.proposals) out(`  ${pad(p.status.toUpperCase(), 10)} ${pad(p.title, 36)} ${K.soft(`yes ${xpc(p.tally.yes)} · no ${xpc(p.tally.no)} · ${p.leftMs ? `ends in ${c.fmtDur(p.leftMs)}` : `ended ${day(p.endsAt)}`}`)}  ${p.z.slice(0, 12)}`);
    });
    if (sub === 'show') { const id = pid(); const p = g.proposals.find((x) => x.z === id); if (!p) throw new Error('no such proposal'); return show(p, () => kv([
      ['title', p.title], ['by', p.by], ['status', p.status], ['changes', Object.entries(p.changes).map(([k, v]) => `${k} = ${v}`).join(', ') || '—'], ['version', p.version ?? '—'],
      ['tally', `yes ${xpc(p.tally.yes)} · no ${xpc(p.tally.no)} · abstain ${xpc(p.tally.abstain)} of ${xpc(p.tally.total)} staked${p.tally.quorum ? ' · quorum reached' : ''}`],
      ['ends', day(p.endsAt)], p.activateAt ? ['activates', day(p.activateAt)] : null, ['votes', String(p.votes.length)], ['id', p.z]])); }
    if (sub === 'params') { const r = await fetchRules(); return show(r, () => { for (const [k, v] of Object.entries(r.rules)) if (typeof v !== 'object') out(`  ${pad(k, 22)} ${v}`); }); }
    if (sub === 'propose') {
      const title = need(rest[1], '"<title>"'); const changes = {};
      if (typeof o.set === 'string') for (const kvp of o.set.split(',')) { const [k, v] = kvp.split('='); if (!k || v === undefined) throw new Error('--set name=value,name=value'); const ms = /[smhd]$/i.test(v) ? c.parseDur(v) : null; changes[k.trim()] = ms ?? (v === 'null' ? null : Number(v)); if (Number.isNaN(changes[k.trim()])) throw new Error(`${k}: a number or a time (6h)`); }
      const version = o.version ? Number(o.version) : null;
      return done('propose', (p) => ch.propose(c.acct(), { title, changes, version }, { onProgress: p }), () => out(K.soft(`  voting lasts ${c.fmtDur(g.rules.voteMs)}`)));
    }
    if (sub === 'vote') { const id = pid(); const choice = need(rest[2], 'yes|no|abstain'); return done(`vote ${choice}`, (p) => ch.vote(c.acct(), id, choice, { onProgress: p })); }
    throw new Error('gov list | show | params | propose | vote');
  }
  const fetchRules = async () => { const s = await c.chain().validators(); return { rules: { ...s.rules } }; };

  async function dealCmds(rest, o) {
    const ch = c.chain(), sub = rest[0] ?? 'list';
    const mine = async () => (c.acct() ? (await ch.escrowsOf(c.acct().address)).filter((e) => !e.type) : []);
    const did = async () => full(rest[1], (await mine()).map((e) => e.id), 'deal');
    const row = (e) => `  ${pad(String(e.status).toUpperCase(), 10)} ${pad(e.role ?? '', 8)} ${padL(xpc(e.amount), 12)} XPC  ${pad(nm(null, e.payer) + ' → ' + (e.toName ?? shortA(e.to)), 34)} ${K.soft(e.memo ?? '')} ${e.id.slice(0, 12)}`;
    if (sub === 'list') return show(await mine(), (l) => { if (!l.length) out(K.soft('  no deals')); for (const e of l) out(row(e)); });
    if (sub === 'show') { const e = await ch.escrowInfo(await did()); return show(e, () => kv([['status', e.status], ['amount', `${xpc(e.amount)} XPC`], ['buyer', e.payerName ?? e.payer], ['seller', e.toName ?? e.to], ['arbiter', e.arbiterName ?? e.arbiter ?? '—'],
      ['deadline', day(e.until) + (e.late ? K.yellow(' (passed)') : '')], ['memo', e.memo ?? '—'], e.note ? ['note', e.note] : null, ['id', e.id]])); }
    if (sub === 'open') {
      const to = await ch.resolve(need(rest[1], '<seller>')), amount = toUnits(need(rest[2], '<xpc>'));
      const arbiter = typeof o.arbiter === 'string' ? await ch.resolve(o.arbiter) : null;
      const until = Date.now() + dur(o.time ?? '7d', '--time', 3600 * SEC, 365 * 864e5);
      const quiet = o.quiet ? dur(o.quiet, '--quiet', 3600 * SEC, 90 * 864e5) : null;
      return done(`open a deal for ${xpc(amount)}`, (p) => ch.escrow(c.acct(), 'open', { to, arbiter, amount, until, memo: typeof o.memo === 'string' ? o.memo : null, quiet }, { onProgress: p }), () => out(K.soft('  the seller gets it when you run: deal release <id>')));
    }
    if (['ship', 'dispute'].includes(sub)) { const id = await did(); const note = rest.slice(2).join(' ') || null; return done(sub, (p) => ch.escrow(c.acct(), sub, { id, note }, { onProgress: p })); }
    if (['release', 'refund', 'claim'].includes(sub)) { const id = await did(); return done(sub, (p) => ch.escrow(c.acct(), sub, { id }, { onProgress: p })); }
    throw new Error('deal open | ship | dispute | release | refund | claim | list | show');
  }

  async function htlcCmds(rest, o) {
    const ch = c.chain(), sub = rest[0] ?? 'list';
    const mine = async () => (c.acct() ? (await ch.escrowsOf(c.acct().address)).filter((e) => e.type === 'htlc') : []);
    const lid = async () => full(rest[1], (await mine()).map((e) => e.id), 'lock');
    const row = (e) => `  ${pad(String(e.status).toUpperCase(), 9)} ${padL(xpc(e.amount), 12)} XPC  ${pad(nm(null, e.payer) + ' → ' + (e.toName ?? shortA(e.to)), 34)} until ${day(e.until)}  ${e.id.slice(0, 12)}`;
    if (sub === 'hash') return out(await sha256Hex(need(rest[1], '<secret hex>')));
    if (sub === 'list') return show(await mine(), (l) => { if (!l.length) out(K.soft('  no hash locks')); for (const e of l) out(row(e)); });
    if (sub === 'show') { const e = await ch.lockInfo(await lid()); return show(e, () => kv([['status', e.status], ['amount', `${xpc(e.amount)} XPC`], ['from', e.payerName ?? e.payer], ['to', e.toName ?? e.to], ['hash (SHA-256)', e.hash], ['until', day(e.until)], ['memo', e.memo || '—'], e.secret ? ['secret', e.secret] : null, ['id', e.id]])); }
    if (sub === 'lock') {
      const to = need(rest[1], '<to>'), amount = toUnits(need(rest[2], '<xpc>'));
      let secret = null, h = typeof o.hash === 'string' ? o.hash.toLowerCase() : null;
      if (h && !/^[0-9a-f]{64}$/.test(h)) throw new Error('--hash: SHA-256, 64 hex characters');
      if (!h) ({ secret, hash: h } = await makeSwapSecret());
      const until = Date.now() + dur(o.time ?? '24h', '--time', 120 * SEC, 30 * 864e5);
      return done(`lock ${xpc(amount)} XPC`, (p) => ch.lock(c.acct(), { to, amount, hash: h, until, memo: typeof o.memo === 'string' ? o.memo : '' }, { onProgress: p }), () => {
        out(`  hash   ${h}`);
        if (secret) out(`  ${K.b('secret')} ${secret}\n${K.soft('  keep it: whoever has it takes the XPC. Unused, they return to you after the time.')}`);
      });
    }
    if (sub === 'unlock') { const id = await lid(); const secret = String(need(rest[2], '<secret>')).toLowerCase(); return done('unlock', (p) => ch.unlock(c.acct(), id, secret, { onProgress: p })); }
    throw new Error('htlc lock | unlock | show | list | hash');
  }

  async function vaultCmds(rest, o) {
    const ch = c.chain(), sub = rest[0] ?? 'list';
    const mine = async () => (c.acct() ? await ch.escrowsOf(c.acct().address) : []);
    const vid = async () => full(rest[1], (await mine()).filter((e) => e.type === 'vault').map((e) => e.id), 'vault');
    const pid = async () => full(rest[1], (await mine()).filter((e) => e.type === 'vspend').map((e) => e.id), 'payment');
    if (sub === 'list') return show((await mine()).filter((e) => e.type === 'vault'), (l) => { if (!l.length) out(K.soft('  no vaults')); for (const v of l) out(`  ${pad(v.name, 24)} ${padL(xpc(v.balance), 14)} XPC  ${v.threshold} of ${v.members.length}  ${v.id.slice(0, 12)}`); });
    if (sub === 'show') {
      const v = await ch.lockInfo(await vid());
      return show(v, () => {
        kv([['vault', v.name], ['balance', `${xpc(v.balance)} XPC (paid out ${xpc(v.paid)})`], ['rule', `${v.threshold} of ${v.members.length} approvals`], ['members', v.memberNames.join(', ')], ['id', v.id]]);
        for (const p of v.spends ?? []) out(`  ${pad((p.expired ? 'EXPIRED' : p.status).toUpperCase(), 8)} ${padL(xpc(p.amount), 12)} XPC → ${pad(p.toName ?? shortA(p.to), 18)} ${p.approvals.length}/${v.threshold} ${p.approvalNames.join(', ')}${p.memo ? K.soft(` · ${p.memo}`) : ''}  ${p.id.slice(0, 12)}`);
      });
    }
    if (sub === 'new') {
      const name = need(rest[1], '"<name>"'); const members = String(need(o.members, '--members @a,@b')).split(',').map((x) => x.trim()).filter(Boolean);
      const n = new Set([...members, c.acct().address]).size; const threshold = Number(o.threshold ?? Math.min(2, n));
      return done(`create vault «${name}»`, (p) => ch.createVault(c.acct(), { name, members, threshold }, { onProgress: p }), (r) => out(K.soft(`  ${threshold} of ${n} · deposit: vault deposit ${r.id.slice(0, 12)} <xpc>`)));
    }
    if (sub === 'deposit') { const id = await vid(); const amount = toUnits(need(rest[2], '<xpc>')); return done(`deposit ${xpc(amount)} XPC`, (p) => ch.deposit(c.acct(), id, amount, { onProgress: p })); }
    if (sub === 'spend') { const id = await vid(); const to = need(rest[2], '<to>'), amount = toUnits(need(rest[3], '<xpc>')); return done(`propose ${xpc(amount)} XPC → ${to}`, (p) => ch.proposeSpend(c.acct(), id, { to, amount, memo: typeof o.memo === 'string' ? o.memo : '' }, { onProgress: p }), () => out(K.soft('  other members: vault approve <payment id>'))); }
    if (sub === 'approve') { const id = await pid(); return done('approve', (p) => ch.approveSpend(c.acct(), id, { onProgress: p })); }
    if (sub === 'revoke') { const id = await pid(); return done('withdraw the payment', (p) => ch.revokeSpend(c.acct(), id, { onProgress: p })); }
    throw new Error('vault new | deposit | spend | approve | revoke | list | show');
  }

  async function subCmds(rest, o) {
    const ch = c.chain(), sub = rest[0] ?? 'list';
    const mine = async () => (c.acct() ? (await ch.escrowsOf(c.acct().address)).filter((e) => e.type === 'sub') : []);
    const sid = async () => full(rest[1], (await mine()).map((e) => e.id), 'subscription');
    const row = (e) => `  ${pad(String(e.status).toUpperCase(), 10)} ${padL(xpc(e.amount), 10)} XPC / ${pad(c.fmtDur(e.period), 7)} ${pad(nm(null, e.payer) + ' → ' + (e.toName ?? shortA(e.to)), 32)} ${e.paid}${e.count ? '/' + e.count : ''} paid${e.status === 'open' ? ` · next ${day(e.next)}` : ''}  ${e.id.slice(0, 12)}`;
    if (sub === 'list') return show(await mine(), (l) => { if (!l.length) out(K.soft('  no subscriptions')); for (const e of l) out(row(e)); });
    if (sub === 'show') { const e = await ch.lockInfo(await sid()); return show(e, () => kv([['status', e.status], ['amount', `${xpc(e.amount)} XPC every ${c.fmtDur(e.period)}`], ['payer', e.payerName ?? e.payer], ['recipient', e.toName ?? e.to], ['paid', `${e.paid}${e.count ? ' of ' + e.count : ''} · ${xpc(e.total)} XPC in all`], e.status === 'open' ? ['next', day(e.next)] : null, ['memo', e.memo || '—'], ['id', e.id]])); }
    if (sub === 'new') {
      const to = need(rest[1], '<to>'), amount = toUnits(need(rest[2], '<xpc>'));
      const period = dur(need(o.every, '--every 30d'), '--every', 60 * SEC, 366 * 864e5);
      const count = o.times ? Number(o.times) : null; if (count !== null && !(Number.isSafeInteger(count) && count >= 1 && count <= 1000)) throw new Error('--times 1–1000');
      return done(`subscribe ${xpc(amount)} XPC every ${c.fmtDur(period)}`, (p) => ch.subscribe(c.acct(), { to, amount, period, count, memo: typeof o.memo === 'string' ? o.memo : '' }, { onProgress: p }), () => out(K.soft('  the recipient takes each period with: sub collect <id> · you end it with: sub cancel <id>')));
    }
    if (sub === 'collect') { const id = await sid(); return done('collect this period', (p) => ch.collect(c.acct(), id, { onProgress: p })); }
    if (sub === 'cancel') { const id = await sid(); return done('end the subscription', (p) => ch.unsubscribe(c.acct(), id, { onProgress: p })); }
    throw new Error('sub new | collect | cancel | list | show');
  }

  async function laterCmds(rest, o) {
    const ch = c.chain();
    const mine = async () => (c.acct() ? (await ch.escrowsOf(c.acct().address)).filter((e) => e.type === 'later') : []);
    if (!rest[0] || rest[0] === 'list') return show(await mine(), (l) => { if (!l.length) out(K.soft('  no scheduled payments')); for (const e of l) out(`  ${pad(String(e.status).toUpperCase(), 9)} ${padL(xpc(e.amount), 12)} XPC  ${pad(nm(null, e.payer) + ' → ' + (e.toName ?? shortA(e.to)), 32)} at ${day(e.at)}${e.memo ? K.soft(' · ' + e.memo) : ''}  ${e.id.slice(0, 12)}`); });
    if (rest[0] === 'recall') { const id = full(rest[1], (await mine()).map((e) => e.id), 'payment'); return done('call the payment back', (p) => ch.recall(c.acct(), id, { onProgress: p })); }
    const to = need(rest[0], '<to>'), amount = toUnits(need(rest[1], '<xpc>'));
    let at;
    if (o.in) at = Date.now() + dur(o.in, '--in', 120 * SEC, 366 * 864e5);
    else { at = Date.parse(need(o.at, '--in 3d or --at 2027-01-01T10:00')); if (!Number.isFinite(at) || at < Date.now() + 120e3) throw new Error('--at: a time at least 2 minutes ahead (2027-01-01T10:00)'); }
    return done(`schedule ${xpc(amount)} XPC for ${day(at)}`, (p) => ch.payLater(c.acct(), { to, amount, at, memo: typeof o.memo === 'string' ? o.memo : '' }, { onProgress: p }), () => out(K.soft('  arrives automatically · until then: later recall <id>')));
  }

  async function offerCmds(rest, o) {
    const ch = c.chain(), sub = rest[0] ?? 'list';
    const oid = async () => full(rest[1], (await ch.offers({ status: 'all', limit: 500 })).map((x) => x.id), 'offer');
    const line = async (x) => `  ${pad(String(x.status).toUpperCase(), 9)} ${pad(await assetFmt(x.give, x.giveAmount), 22)} → ${pad(await assetFmt(x.want, x.wantAmount), 22)} ${pad(nm(x.makerNick, x.maker), 16)} ${K.soft(x.to ? 'private' : '')} ${x.id.slice(0, 12)}`;
    if (sub === 'list') {
      const l = await ch.offers({ status: o.all ? 'all' : 'open', asset: typeof o.asset === 'string' ? asset(o.asset) : null, who: o.mine ? c.acct()?.address ?? null : null });
      if (c.json()) return out(JSON.stringify(l, null, 1));
      if (!l.length) out(K.soft('  no open offers'));
      for (const x of l) out(await line(x));
      return;
    }
    if (sub === 'show') { const x = await ch.offerInfo(await oid()); if (c.json()) return out(JSON.stringify(x, null, 1)); out(await line(x)); return kv([['until', day(x.until)], ['id', x.id]]); }
    if (sub === 'new') {
      const give = asset(rest[1]), giveAmount = await assetAmount(give, need(rest[2], '<give amount>')), want = asset(rest[3]), wantAmount = await assetAmount(want, need(rest[4], '<want amount>'));
      const days = Number(o.days ?? 7); if (!(days >= 1 && days <= 90)) throw new Error('--days 1–90');
      const to = typeof o.to === 'string' ? await ch.resolve(o.to) : null;
      return done('place the offer', (p) => ch.offer(c.acct(), { give, giveAmount, want, wantAmount, to, days }, { onProgress: p }), () => out(K.soft('  what you give is held until it is taken or cancelled')));
    }
    if (sub === 'take') { const id = await oid(); return done('take the offer', (p) => ch.takeOffer(c.acct(), id, { onProgress: p })); }
    if (sub === 'cancel') { const id = await oid(); return done('cancel the offer', (p) => ch.cancelOffer(c.acct(), id, { onProgress: p })); }
    throw new Error('offer new | list | show | take | cancel');
  }

  async function tokenCmds(rest, o) {
    const ch = c.chain(), sub = rest[0] ?? 'list';
    if (sub === 'list') return show(await ch.tokensOf(c.acct().address), (l) => { if (!l.length) out(K.soft('  no tokens')); for (const t of l) out(`  ${pad(t.label ?? t.symbol, 14)} ${padL(tokFmt(t.amount, t.decimals ?? 0), 20)}  ${K.soft(t.name)}  ${t.id}`); });
    if (sub === 'all') return show(await ch.tokens(), (l) => { for (const t of l) out(`  ${pad(t.label ?? t.symbol, 14)} ${pad(t.name, 28)} supply ${padL(tokFmt(t.supply, t.decimals ?? 0), 18)}  ${t.id}`); });
    if (sub === 'info') { const t = await ch.tokenInfo(await findToken(rest[1])); return show(t, () => kv([['token', `${t.label ?? t.symbol} · ${t.name}`], ['supply', tokFmt(t.supply, t.decimals) + (t.max ? ` of max ${tokFmt(t.max, t.decimals)}` : '')], ['decimals', t.decimals], ['mintable', t.mintable && !t.frozen ? 'yes' : 'no'], ['issuer', t.issuerNick ? '@' + t.issuerNick : t.issuer ?? '—'], ['holders', t.holders], ['id', t.id]])); }
    if (sub === 'create') {
      const symbol = String(need(rest[1], '<SYM>')).toUpperCase(), name = need(rest[2], '"<name>"'), decimals = Number(o.decimals ?? 0);
      const supply = tokUnits(need(o.supply, '--supply'), decimals), max = o.max ? tokUnits(o.max, decimals) : null;
      return done(`create ${symbol}`, (p) => ch.token(c.acct(), 'create', { symbol, name, decimals, supply, max, mintable: Boolean(o.mintable) }, { onProgress: p }), (r) => out(`  token id ${r.tokenId}`));
    }
    const id = await findToken(rest[1]);
    if (sub === 'send') { const to = await ch.resolve(need(rest[2], '<to>')); const amount = tokUnits(need(rest[3], '<n>'), await decimalsOf(id)); return done('token send', (p) => ch.token(c.acct(), 'send', { id, to, amount, memo: typeof o.memo === 'string' ? o.memo : null }, { onProgress: p })); }
    if (sub === 'mint') { const to = await ch.resolve(need(rest[2], '<to>')); const amount = tokUnits(need(rest[3], '<n>'), await decimalsOf(id)); return done('mint', (p) => ch.token(c.acct(), 'mint', { id, to, amount }, { onProgress: p })); }
    if (sub === 'burn') { const amount = tokUnits(need(rest[2], '<n>'), await decimalsOf(id)); return done('burn', (p) => ch.token(c.acct(), 'burn', { id, amount }, { onProgress: p })); }
    if (sub === 'freeze') return done('freeze minting', (p) => ch.token(c.acct(), 'freeze', { id }, { onProgress: p }));
    if (sub === 'retire') return done('retire', (p) => ch.token(c.acct(), 'retire', { id }, { onProgress: p }));
    throw new Error('token list | all | info | create | send | mint | burn | freeze | retire');
  }

  async function launchCmds(rest, o) {
    const ch = c.chain(), sub = rest[0] ?? 'list';
    const slip = Number(o.slip ?? 2); if (!(slip >= 0 && slip <= 50)) throw new Error('--slip 0–50 (%)');
    const minOf = (q) => (q && Number.isFinite(q.out ?? q.tokens ?? q.xpc) ? Math.floor((q.out ?? q.tokens ?? q.xpc) * (1 - slip / 100)) : 0);
    if (sub === 'list') return show(await ch.launches({}), (l) => { if (!l.length) out(K.soft('  nothing launched')); for (const x of l) out(`  ${pad(x.label ?? x.symbol, 16)} ${pad(x.status, 6)} ${pad(x.name, 26)} ${x.curve ? `${(100 * x.curve.progress).toFixed(1)}% sold` : 'pool'}  ${x.id}`); });
    if (sub === 'new') {
      const padArg = need(rest[1], '<pad: @owner or pad id>');
      const service = /^[0-9a-f]{16}$/.test(padArg) ? padArg : (await ch.padInfo(await ch.resolve(padArg))).id;
      const symbol = String(need(rest[2], '<SYM>')).toUpperCase(), name = need(rest[3], '"<name>"');
      return done(`launch ${symbol}`, (p) => ch.launch(c.acct(), { service, symbol, name, about: typeof o.about === 'string' ? o.about : '', image: typeof o.image === 'string' ? o.image : '', buy: o.buy ? toUnits(o.buy) : 0 }, { onProgress: p }), (r) => out(`  token id ${r.tokenId}`));
    }
    const id = await findToken(rest[1]);
    const info = await ch.launchInfo(id);
    if (sub === 'show') return show(info, () => kv([['token', `${info.label} · ${info.name}`], ['by', info.authorNick ? '@' + info.authorNick : info.author], ['status', info.status], ['price', `${info.price} XPC`],
      info.curve ? ['curve', `${(100 * info.curve.progress).toFixed(2)}% sold · ${xpc(info.curve.xpc)} XPC in`] : ['pool', info.pool ? `${xpc(info.pool.x)} XPC · ${tokFmt(info.pool.t ?? 0, info.decimals)} ${info.symbol}` : '—'],
      ['fees', info.fees ? `${info.fees.feeBps / 100}% (author ${info.fees.authorBps / 100}% of it)` : '—'], ['about', info.about || '—'], ['id', id]]));
    if (sub === 'quote') { const op = need(rest[2], 'buy|sell|swap'); const give = o.give === 'token' ? 'token' : 'XPC'; const amount = op === 'buy' || (op === 'swap' && give === 'XPC') ? toUnits(need(rest[3], '<amount>')) : tokUnits(need(rest[3], '<amount>'), info.decimals); return show(await ch.launchQuote(id, { op, amount, give }), (q) => kv(Object.entries(q ?? { quote: 'not available' }).map(([k, v]) => [k, String(v)]))); }
    if (sub === 'buy') { const x = toUnits(need(rest[2], '<xpc>')); const q = await ch.launchQuote(id, { op: 'buy', amount: x }); return done(`buy for ${xpc(x)} XPC`, (p) => ch.buy(c.acct(), id, x, minOf(q), { onProgress: p })); }
    if (sub === 'sell') { const n = tokUnits(need(rest[2], '<amount>'), info.decimals); const q = await ch.launchQuote(id, { op: 'sell', amount: n }); return done('sell', (p) => ch.sell(c.acct(), id, n, minOf(q), { onProgress: p })); }
    if (sub === 'swap') { const give = /^xpc$/i.test(need(rest[2], 'XPC|token')) ? 'XPC' : 'token'; const n = give === 'XPC' ? toUnits(need(rest[3], '<amount>')) : tokUnits(need(rest[3], '<amount>'), info.decimals); const q = await ch.launchQuote(id, { op: 'swap', amount: n, give }); return done('swap', (p) => ch.poolSwap(c.acct(), id, give, n, minOf(q), { onProgress: p })); }
    throw new Error('launch list | show | quote | new | buy | sell | swap');
  }

  async function padCmds(rest, o) {
    const ch = c.chain(), sub = rest[0] ?? 'show';
    if (sub === 'show') { const who = rest[1] ? await ch.resolve(rest[1]) : need(c.acct(), 'a wallet or <who>').address; return show(await ch.padInfo(who), (p) => kv([['pad id', p.id], ['open', p.open ? 'yes' : 'no'], p.open ? ['fee', `${p.feeBps / 100}% (token author ${p.authorBps / 100}% of it)`] : null, ['deposits', Object.entries(p.deposits ?? {}).map(([k, v]) => `${k} ${xpc(v)}`).join(' · ')]])); }
    if (sub === 'open') { const fee = Math.round(Number(o.fee ?? 1) * 100), author = Math.round(Number(o.author ?? 30) * 100); return done('open launchpad', (p) => ch.openLaunchpad(c.acct(), { feeBps: fee, authorBps: author }, { onProgress: p }), (r) => out(`  pad id ${r.padId} — others launch with: launch new ${r.padId} SYM "Name"`)); }
    if (sub === 'close') return done('close launchpad', (p) => ch.closeLaunchpad(c.acct(), { onProgress: p }));
    throw new Error('pad show | open | close');
  }

  async function guardCmds(rest, o) {
    const ch = c.chain(), sub = rest[0] ?? 'show';
    if (sub === 'show') {
      const who = rest[1] ?? need(c.acct(), 'a wallet or <who>').address;
      return show(await ch.guardInfo(who), (g) => {
        if (!g.guard) out(K.soft('  no protection'));
        else kv([['guardians', g.guard.guardians.map((x) => x.name).join(', ') || '—'], ['recovery needs', String(g.guard.threshold)], ['daily limit', g.guard.limit === null ? 'none' : `${xpc(g.guard.limit)} XPC · sent today ${xpc(g.sentToday)}`]]);
        if (g.pending) out(K.yellow(`  a change waits until ${day(g.pending.at)}: guardians ${g.pending.guardians.map((x) => x.name).join(', ') || '—'}, limit ${g.pending.limit === null ? 'none' : xpc(g.pending.limit)}`));
        if (g.recovery) out(K.yellow(`  guardians (${g.recovery.by.join(', ')}) ask to move everything to ${g.recovery.toName} at ${day(g.recovery.at)} — if this is not you: recover cancel`));
        if (g.guarding?.length) out(K.soft(`  you guard: ${g.guarding.map((x) => x.name).join(', ')}`));
      });
    }
    if (sub === 'set' || sub === 'off') {
      const guardians = sub === 'off' ? [] : typeof o.guardians === 'string' ? o.guardians.split(',').map((s) => s.trim()).filter(Boolean) : [];
      if (guardians.length > 5) throw new Error('up to 5 guardians');
      const limit = sub === 'off' || o.limit === undefined || o.limit === 'none' ? null : toUnits(o.limit);
      const threshold = o.threshold ? Number(o.threshold) : null;
      if (threshold !== null && !(threshold >= 1 && threshold <= guardians.length)) throw new Error(`--threshold 1–${guardians.length}`);
      return done('set protection', (p) => ch.setGuard(c.acct(), { guardians, threshold, limit }, { onProgress: p }), (r) => out(K.soft(r.delayed ? '  protection was on and no guardian co-signed: the change applies after the 7-day delay' : '  applies with the next seal')));
    }
    throw new Error('guard show | set | off');
  }

  async function recoverCmds(rest) {
    const ch = c.chain(), sub = rest[0];
    if (sub === 'start') {
      const r = await c.work('recovery request', (p) => ch.recoverRequest(c.acct(), need(rest[1], '<account>'), need(rest[2], '<new address>'), { onProgress: p }));
      const file = need(rest[3], '<file>'); writeFileSync(file, JSON.stringify(r, null, 1));
      return out(`  saved ${file} (1 signature) — other guardians: recover sign ${file} · then: recover send ${file}`);
    }
    if (sub === 'sign') { const file = need(rest[1], '<file>'); const r = await ch.signRecover(c.acct(), JSON.parse(readFileSync(file, 'utf8'))); writeFileSync(file, JSON.stringify(r, null, 1)); return out(`  ${r.sigs.length} signature(s) in ${file}`); }
    if (sub === 'send') { const r = JSON.parse(readFileSync(need(rest[1], '<file>'), 'utf8')); return done('send recovery request', () => ch.submitRecover(r), () => out(K.soft('  runs after the recovery delay unless the owner cancels'))); }
    if (sub === 'cancel') return done('cancel recovery', (p) => ch.cancelRecover(c.acct(), { onProgress: p }));
    throw new Error('recover start | sign | send | cancel');
  }

  async function profileCmds(rest, o) {
    const ch = c.chain();
    if (rest[0] === 'set') {
      const f = {}; if (typeof o.name === 'string') f.name = o.name; if (typeof o.bio === 'string') f.bio = o.bio;
      if (o.commission !== undefined) f.commission = o.commission === 'none' ? null : Number(o.commission);
      if (!Object.keys(f).length) throw new Error('profile set --name "…" --bio "…" --commission 10');
      return done('update profile', (p) => ch.setProfile(c.acct(), f, { onProgress: p }));
    }
    const who = rest[0] ?? need(c.acct(), 'a wallet or <who>').address;
    return show(await ch.profile(who), (r) => { const p = r.pending?.at(-1) ?? r.profile; kv([['address', r.address], ['nick', r.nick ? '@' + r.nick : '—'], ['name', p?.name || '—'], ['bio', p?.bio || '—'], p?.commission != null ? ['commission', `${p.commission}%`] : null, ['messenger', p?.msg ? 'on (post-quantum keys published)' : 'off'], r.pending?.length ? ['pending', 'a newer version waits for a seal'] : null]); });
  }

  async function invoiceCmds(rest, o) {
    if (rest[0] === 'new') {
      const units = toUnits(need(rest[1], '<xpc>'));
      const expires = o.expires ? Date.now() + dur(o.expires, '--expires', 60 * SEC, 365 * 864e5) : null;
      const { uri } = await makeInvoice({ to: c.acct().address, units, memo: typeof o.memo === 'string' ? o.memo : 'payment', expires, label: typeof o.label === 'string' ? o.label : '' }, c.acct());
      return c.json() ? out(JSON.stringify({ uri })) : out(`  ${uri}\n${K.soft('  signed by your key: the payer sees it really comes from you')}`);
    }
    if (rest[0] === 'pay') {
      const inv = await parseInvoice(need(rest[1], '<link>'));
      out(`  pay ${K.b(xpc(inv.units))} XPC to ${inv.label || shortA(inv.to)}${inv.memo ? ` · ${inv.memo}` : ''}${inv.signed ? K.green(' · signed ✓') : K.soft(' · not signed')}`);
      return done('pay the invoice', (p) => c.chain().payInvoice(c.acct(), inv, { onProgress: p }));
    }
    throw new Error('invoice new | pay');
  }

  async function loginCmd(rest, o) {
    const req = parseRequest(need(rest.join(' '), '<code or link from the site>'));
    const problem = requestProblem(req);
    if (problem) throw new Error(problem);
    const a = c.acct();
    const needs = describeNeeds(req.need);
    let have = null;
    if (needs.length) have = await checkNeeds(a.address, req.need, { node: (p) => c.chain().account(a.address).then((x) => x.raw) }).catch(() => null);
    if (!c.json()) {
      out('');
      kv([
        ['site', K.b(req.domain)],
        req.statement && ['says', req.statement],
        ['account', a.address],
        needs.length && ['asks for', needs.join(', ') + (have ? (have.ok ? K.green('  · you have it') : K.yellow(`  · missing: ${have.missing.join(', ')}`)) : '')],
        ['reply to', req.callback ? new URL(req.callback).host + new URL(req.callback).pathname : K.soft('none: the proof is printed for you to paste')],
        ['valid for', c.fmtDur(Math.max(0, req.expiresAt - Date.now()))],
      ]);
      out(K.soft(`  The site learns your address${have?.nick ? ' and @' + have.nick : ''}. Nothing is sent from your account and nothing is spent.`));
      out(K.soft(`  Sign in only if you are on ${req.domain} yourself right now.`));
    }
    if (!o.yes && !(c.yesNo && await c.yesNo(`Sign in to ${req.domain}?`))) { out('  not signed'); return; }
    const proof = await a.signLogin(req);
    if (!req.callback || o.print) return out(c.json() ? JSON.stringify(proof) : `  proof (paste it on the site):\n${JSON.stringify(proof)}`);
    await c.work(`send to ${req.domain}`, () => deliverProof(req, proof));
    if (c.json()) out(JSON.stringify({ ok: true, domain: req.domain })); else out(`  ${K.green('✓')} signed in to ${req.domain}: go back to the site`);
  }

  async function randCmds(rest, o) {
    const ch = c.chain();
    if (rest[0] === 'commit') {
      const { secret, c: commit } = makeSecret();
      const r = await act('commit', (p) => ch.rand(c.acct(), 'commit', { c: commit, note: typeof o.note === 'string' ? o.note : '' }, { onProgress: p }));
      if (!c.json()) { out(`  id ${r.id}\n  ${K.b('secret')} ${secret}\n${K.soft('  keep the secret; after the next seal: rand reveal <id> <secret>')}`); await c.sealed(r.id); }
      return;
    }
    if (rest[0] === 'reveal') { const id = need(rest[1], '<id>'), secret = need(rest[2], '<secret>'); return done('reveal', (p) => ch.rand(c.acct(), 'reveal', { id, secret }, { onProgress: p })); }
    if (rest[0] === 'show') { const r = await ch.randInfo(need(rest[1], '<id>')); return show(r, () => kv([['by', r.byNick ? '@' + r.byNick : r.by], ['note', r.note || '—'], ['status', r.secret ? 'revealed' : 'waiting for reveal'], r.result ? ['result', r.result] : null, r.check ? ['check', r.check] : null])); }
    throw new Error('rand commit | reveal | show');
  }

  async function explorer(cmd, rest, o) {
    const ch = c.chain();
    if (cmd === 'stats') return show(await ch.stats(), (s) => kv(Object.entries(s).filter(([, v]) => typeof v !== 'object').map(([k, v]) => [k, typeof v === 'number' ? v.toLocaleString('en-US') : String(v)])));
    if (cmd === 'recent') return show(await ch.recent(), (r) => { for (const x of (r.items ?? r).slice(0, Number(rest[0]) || 20)) out(`  ${day(x.time)}  ${evt(x, shortA)}  ${K.soft((x.id ?? '').slice(0, 12))}`); });
    if (cmd === 'seal') { const s = await ch.seal(need(rest[0], '<height>')); return show(s, () => kv(Object.entries(s).filter(([, v]) => typeof v !== 'object' || v === null).map(([k, v]) => [k, k === 'time' ? day(v) : String(v)]))); }
    if (cmd === 'tx') {
      const r = await ch.tx(need(rest[0], '<id>'));
      return show(r, () => {
        const x = r.object ?? {};
        kv([['state', r.state ?? '—'], ['kind', x.kind ?? (x.moves ? (x.lock ? 'stake' : x.nick ? `nick ${x.nick.op}` : 'transfer') : '—')], x.from ? ['from', x.from.length > 60 ? addressOf(x.from) : x.from] : null, x.to ? ['to', x.to] : null,
          x.moves ? ['amount', `${xpc(x.moves.reduce((n, m) => n + m.ranges.reduce((s, [a, b]) => s + b - a + 1, 0), 0))} XPC`] : null, x.op ? ['op', x.op] : null, x.memo ? ['memo', x.memo] : null, x.time ? ['time', day(x.time)] : null,
          x.u ? ['signature', `Ed25519 + ML-DSA-87 · ${x.u.length / 2} bytes`] : null, ['id', x.z ?? rest[0]]]);
      });
    }
    if (cmd === 'account') {
      const who = need(rest[0], '<who>'); const a = await ch.resolve(who);
      const [acc, prof, toks] = await Promise.all([ch.account(a), ch.profile(a).catch(() => null), ch.tokensOf(a).catch(() => [])]);
      const staked = (acc.raw.unspent ?? []).filter((u) => u.lock).reduce((n, u) => n + u.ranges.reduce((s, [x, y]) => s + y - x + 1, 0), 0);
      return show({ ...acc, raw: undefined, staked, profile: prof?.profile ?? null, tokens: toks }, () => kv([['address', a], ['nick', acc.nick ? '@' + acc.nick : '—'], ['free', `${xpc(acc.balance)} XPC`], ['staked', `${xpc(staked)} XPC`], ['incoming', `${xpc(acc.pending - staked > 0 ? acc.pending - staked : 0)} XPC`], prof?.profile?.name ? ['name', prof.profile.name] : null, toks.length ? ['tokens', toks.map((t) => `${tokFmt(t.amount, t.decimals ?? 0)} ${t.label ?? t.symbol}`).join(', ')] : null]));
    }
    if (cmd === 'watch') {
      const until = Date.now() + (Number(rest[0]) || 60) * SEC; const seen = new Set(); let first = true;
      out(K.soft(`  live events for ${Number(rest[0]) || 60}s…`));
      while (Date.now() < until) {
        const r = await ch.recent().catch(() => null);
        const items = (r?.items ?? r ?? []).slice().reverse();
        for (const x of items) { const k = x.id ?? x.z ?? JSON.stringify(x); if (seen.has(k)) continue; seen.add(k); if (!first) out(c.json() ? JSON.stringify(x) : `  ${day(x.time)}  ${evt(x, shortA)}`); }
        first = false; await new Promise((res) => setTimeout(res, 3000));
      }
      return;
    }
  }

  return {
    async run(cmd, rest, o) {
      switch (cmd) {
        case 'validators': case 'stake': case 'unstake': await stakeCmds(cmd, rest, o); return true;
        case 'gov': await govCmds(rest, o); return true;
        case 'deal': await dealCmds(rest, o); return true;
        case 'htlc': await htlcCmds(rest, o); return true;
        case 'vault': await vaultCmds(rest, o); return true;
        case 'sub': await subCmds(rest, o); return true;
        case 'later': await laterCmds(rest, o); return true;
        case 'offer': await offerCmds(rest, o); return true;
        case 'token': await tokenCmds(rest, o); return true;
        case 'launch': await launchCmds(rest, o); return true;
        case 'pad': await padCmds(rest, o); return true;
        case 'guard': await guardCmds(rest, o); return true;
        case 'recover': await recoverCmds(rest, o); return true;
        case 'profile': await profileCmds(rest, o); return true;
        case 'invoice': await invoiceCmds(rest, o); return true;
        case 'rand': await randCmds(rest, o); return true;
        case 'login': await loginCmd(rest, o); return true;
        case 'account': case 'tx': case 'seal': case 'recent': case 'stats': case 'watch': await explorer(cmd, rest, o); return true;
        default: return false;
      }
    },
  };
}
