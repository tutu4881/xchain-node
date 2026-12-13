#!/usr/bin/env node
// xchain — the console wallet. Works with ANY xchain node, needs no website.
//
//   xchain                 the command center: full screen, live system + network panels, a real command terminal
//   xchain menu            the classic arrow-key screens (simple mode)
//   xchain expert          a command prompt with Tab completion (expert mode)
//   xchain <command> …     one command and exit (scripts):  xchain send @bob 2.5 --hold 30s
//
// Keys live only on this computer (~/.xchain, encrypted with your password). Nodes: a built-in list, then any you
// add (xchain node add https://…); if one does not answer, the next one is used. Zero dependencies: Node.js 18+.

import { readFileSync, writeFileSync, mkdirSync, existsSync, readdirSync, renameSync, rmSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { emitKeypressEvents, createInterface } from 'node:readline';
import { execFileSync } from 'node:child_process';
import { Account, XChain, formatXPC, parseXPC, UNIT, isAddress } from '../sdk/xchain.mjs';
import { verifySig, canon, hash, Keypair, randomBytes, wordlist } from '../sdk/xcrypto.mjs';
import { createHash } from 'node:crypto';
import { commandCenter, menuScreen } from './cc-ui.mjs';
import { LOGO_ART, paintRow } from './cc-intro.mjs';
import { makeTrust, doctor, MAINNET } from './cc-trust.mjs';
import { makeLight, LightError } from './cc-light.mjs';
import { extraCommands, HELP2, CMDS2, SUB2, isReadOnly } from './cc-cmds.mjs';

const VERSION = '1.3.0';
const HERE = dirname(fileURLToPath(import.meta.url));
const HOME = process.env.XCHAIN_HOME || join(homedir(), '.xchain');
const CFG_FILE = join(HOME, 'config.json');
const DEFAULT_NODES = ['https://node.xchaincorex.com'];
// The release public key (the same one nodes trust for updates). tools/pack-cli.mjs writes it in; null in a source checkout.
const RELEASE_PUB = null;
// The key handovers known when this copy was packed (src/release.mjs: the old key and the new key both sign "old → new").
const RELEASE_HANDOVERS = [];

// Today's release key: follow the handovers from the first key (pinned ones and those the manifest carries).
async function todayReleaseKey(chain) {
  const next = new Map();
  for (const h of [...RELEASE_HANDOVERS, ...(Array.isArray(chain) ? chain.slice(0, 16) : [])]) {
    if (!h || h.kind !== 'xchain/key-handover' || h.v !== 1 || typeof h.from !== 'string' || typeof h.to !== 'string' || h.from === h.to || !Number.isSafeInteger(h.at)) continue;
    if (Object.keys(h).filter((k) => k !== 'u' && k !== 'w').sort().join(',') !== 'at,from,kind,to,v') continue;
    const z = hash('xchain/key-handover/v1|' + canon({ kind: h.kind, v: h.v, from: h.from, to: h.to, at: h.at }));
    if (!(await verifySig(h.from, z, h.u)) || !(await verifySig(h.to, z, h.w))) continue;
    if (next.has(h.from) && next.get(h.from) !== h.to) throw new Error('two different handovers from one release key: it may be stolen, do not trust this release');
    next.set(h.from, h.to);
  }
  let pub = RELEASE_PUB;
  const seen = new Set([pub]);
  for (let i = 0; i < 16 && next.has(pub); i++) { pub = next.get(pub); if (seen.has(pub)) throw new Error('the key handovers go round in a circle'); seen.add(pub); }
  return pub;
}

// xchain verify <file> <manifest.json>: is this copy the one the release key signed? Works offline, needs no wallet.
async function verifyCopy(file, manifestFile) {
  if (!file || !manifestFile) throw new Error('usage: xchain verify <xchain.mjs> <xchain-cli.json>');
  if (!RELEASE_PUB) throw new Error('this copy has no release key built in (a source checkout): verify with a packed copy');
  const m = JSON.parse(readFileSync(manifestFile, 'utf8'));
  const body = { kind: m.kind, v: m.v, build: m.build, sha384: m.sha384, size: m.size, published: m.published, notes: m.notes };
  if (m.kind !== 'xchain/cli-release' || m.v !== 1) throw new Error('this is not an xchain console release manifest');
  if (!(await verifySig(await todayReleaseKey(m.chain), hash('xchain/release/v1|' + canon(body)), m.u))) throw new Error('the signature is NOT valid: do not use this manifest');
  const bytes = readFileSync(file);
  const sha = createHash('sha384').update(bytes).digest('hex');
  if (sha !== m.sha384 || bytes.length !== m.size) throw new Error(`the file does NOT match the signed release (SHA-384 ${sha.slice(0, 16)}…): someone changed it`);
  out(`${K.green('✓')} genuine: build ${m.build}, signed ${new Date(m.published).toISOString().slice(0, 10)}${m.notes ? ` — ${m.notes}` : ''}
  SHA-384 ${sha}`);
}

// ───────────── look ─────────────
const tty = process.stdout.isTTY && !process.env.NO_COLOR;
const esc = (c) => (s) => (tty ? `\x1b[${c}m${s}\x1b[0m` : String(s));
// black and white only: white = important, greys = the rest, inverse = chosen
const K = { dim: esc('2'), b: esc('1;38;5;231'), cyan: esc('38;5;252'), green: esc('1;38;5;231'), red: esc('1;38;5;231'), yellow: esc('38;5;252'), mag: esc('38;5;252'), inv: esc('7'), acc: esc('1;38;5;231'), soft: esc('38;5;245') };
const FR = esc('38;5;242');                     // window frames
const SEL = esc('48;5;231;38;5;16;1');          // the chosen row: white bar, black text
const G3 = esc('38;5;238');
const grad = (s) => K.b(s);
const pill = (text, ok) => (ok ? SEL : esc('48;5;238;38;5;231;1'))(` ${text} `);
// A window: title tab on the top line; active → white frame. lines are cut to fit.
function win(title, lines, w, h, { active = false, right = '' } = {}) {
  const F = active ? K.b : FR, inner = w - 2;
  const t = ` ${active ? SEL(` ${title} `) : K.b(title)} `;
  const top = F('┌─') + t + F('─'.repeat(Math.max(0, inner - 1 - vlen(t) - (right ? vlen(right) + 2 : 0)))) + (right ? ` ${right} ` : '') + F('┐');
  const body = Array.from({ length: Math.max(0, h - 2) }, (_, i) => F('│') + ' ' + pad(cut2(lines[i] ?? '', inner - 2), inner - 2) + ' ' + F('│'));
  return [top, ...body, F('└' + '─'.repeat(inner) + '┘')];
}
const sideBySide = (...ws) => ws[0].map((_, i) => ws.map((x) => x[i] ?? '').join(' '));
const statusBar = (w, left, right = '') => { const r = right ? cut(right, Math.max(0, w - vlen(left) - 6)) : ''; return SEL(pad(` ${left}`, w - vlen(r) - 1) + r + ' '); };

// Start-up: real checks, one line each, no animation. A failed crypto self-test stops the app.
async function selfTest() {
  const t = Date.now(), kp = await Keypair.fromEntropy(randomBytes(32)), z = hash('xchain/self-test/' + t);
  const u = await kp.sign(z);
  if (!(await verifySig(kp.pub, z, u))) throw new Error('signature self-test FAILED');
  if (await verifySig(kp.pub, hash('other'), u)) throw new Error('a wrong signature passed');
  return `ML-DSA-87 + Ed25519 sign/verify · ${Date.now() - t} ms`;
}
async function startUp() {
  out(`${K.b('xchain')} ${K.soft(VERSION)}`);
  out(`  ${K.green('✓')} ${pad('keys', 8)} ${HOME.replace(homedir(), '~').replace(/\\/g, '/')} · ${existsSync(CFG_FILE) ? `${cfg.wallets.length} wallet${cfg.wallets.length === 1 ? '' : 's'}` : 'first start'}`);
  try { out(`  ${K.green('✓')} ${pad('crypto', 8)} ${await selfTest()}`); } catch (e) { throw new Error(`crypto self-test: ${e.message} — do not use this copy`); }
  const s = await trust.survey({ fresh: true });
  out(netLine(s));
  useGoodNodes();
  if (s.good.length) out(await chainLine(s));
}
// The tip seal checked here: validator sets walked from the checkpoint, then the tip's certificate.
async function chainLine(s) {
  const tip = Math.max(...s.good.map((r) => r.height));
  try {
    if (!(await light.init())) return `  ${K.soft('·')} ${pad('chain', 8)} ${K.soft('no checkpoint for this network: signatures are not checked here')}`;
    const t0 = Date.now();
    await light.sync();
    const r = await light.seal(tip);
    return `  ${K.green('✓')} ${pad('chain', 8)} ${r.old ? K.soft(r.note) : `tip #${tip.toLocaleString('en-US')} signed by ${r.signers}/${r.of} validators · ${r.pct}% of stake`} ${K.soft(`· sets verified from #${light.checkpoint().h.toLocaleString('en-US')} · ${Date.now() - t0} ms`)}`;
  } catch (e) { return `  ${/needs an update/.test(e.message) ? K.yellow('!') : K.red('✗')} ${pad('chain', 8)} ${e.message}`; }
}
// One line about the network: pinned id, the best node, agreement, warnings.
function netLine(s) {
  const tag = s.expected ? `${s.expected === MAINNET ? 'mainnet' : 'net ' + s.expected.slice(0, 8) + '…'} pinned` : 'no network yet';
  if (!s.good.length) return `  ${K.red('✗')} ${pad('network', 8)} ${tag} · no node of this network answered${s.rows.some((r) => r.ok && !r.netOk) ? ' (some answered from ANOTHER network — ignored)' : ''}`;
  const best = [...s.synced].sort((a, b) => a.ms - b.ms)[0];
  const wrong = s.rows.filter((r) => r.ok && !r.netOk).length;
  const agree = s.good.length === 1 ? K.soft('1 node · add another to cross-check') : `${s.synced.length}/${s.good.length} nodes in sync`;
  return `  ${K.green('✓')} ${pad('network', 8)} ${tag} · ${trust.host(best.n)} seal #${best.height.toLocaleString('en-US')} · ${best.ms} ms · ${agree}${wrong ? K.red(` · ${wrong} node(s) on another network ignored`) : ''}`;
}
const strip = (s) => String(s).replace(/\x1b\[[0-9;]*m/g, '');
const vlen = (s) => [...strip(s)].length;
const pad = (s, n) => s + ' '.repeat(Math.max(0, n - vlen(s)));
const padL = (s, n) => ' '.repeat(Math.max(0, n - vlen(s))) + s;
const cut = (s, n) => ([...String(s)].length > n ? [...String(s)].slice(0, n - 1).join('') + '…' : String(s));
const W = () => Math.max(64, Math.min((process.stdout.columns || 80) - 1, 110));
const xpc = (u) => formatXPC(u, { ticker: false });
const shortA = (a) => (a ? `${a.slice(0, 8)}…${a.slice(-4)}` : '—');
const ago = (t) => { const s = Math.max(0, (Date.now() - t) / 1000); return s < 60 ? `${Math.round(s)}s` : s < 3600 ? `${Math.round(s / 60)}m` : s < 86400 ? `${Math.round(s / 3600)}h` : `${Math.round(s / 86400)}d`; };
const clear = () => { if (tty) process.stdout.write('\x1b[2J\x1b[3J\x1b[H'); };
// The command center catches command output into its terminal panel; otherwise it goes to stdout.
let sink = null;
const out = (s = '') => (sink ? sink.line(String(s)) : process.stdout.write(s + '\n'));

// A box: top title on the left, tag on the right, rows inside, a hint line at the bottom.
function box(rows, { title = '', tag = '', hint = '', w = W() } = {}) {
  const inner = w - 2;
  const t = ` ${SEL(` ${title} `)} `;
  const lines = [FR('┌─') + t + FR('─'.repeat(Math.max(0, inner - 1 - vlen(t) - (tag ? vlen(tag) + 2 : 0)))) + (tag ? ` ${tag} ` : '') + FR('┐')];
  for (const r of rows) {
    if (r === '---') { lines.push(FR('├' + '─'.repeat(inner) + '┤')); continue; }
    if (Array.isArray(r) && r[0] === '--') { const x = ` ${r[1]} `; lines.push(FR('├─') + K.b(x) + FR('─'.repeat(Math.max(0, inner - 1 - vlen(x))) + '┤')); continue; }
    lines.push(FR('│') + ' ' + pad(cut2(r, inner - 2), inner - 2) + ' ' + FR('│'));
  }
  lines.push(FR('└' + '─'.repeat(inner) + '┘'));
  if (hint) lines.push(statusBar(w, hint));
  return lines.join('\n');
}
const cut2 = (s, n) => (vlen(s) <= n ? s : cut(strip(s), n));
const LOGO = () => LOGO_ART.map((l) => (tty ? paintRow(l) + '[0m' : l));
const TAG = ['', K.soft(`wallet · v${VERSION}`), '', K.soft('signatures'), K.soft('ML-DSA-87 + Ed25519')];
const bar = (part, whole, n = 28) => { const k = whole > 0 ? Math.round((part / whole) * n) : 0; return K.b('█'.repeat(k)) + G3('█'.repeat(Math.max(0, n - k))); };

// ───────────── input ─────────────
let rawOn = false;
function setRaw(on) { if (process.stdin.isTTY && rawOn !== on) { process.stdin.setRawMode(on); rawOn = on; } }
let kp = false;
const keys = () => { if (!kp) { emitKeypressEvents(process.stdin); kp = true; } };
const key = () => new Promise((res) => { keys(); setRaw(true); process.stdin.resume(); process.stdin.once('keypress', (s, k) => { if (k?.ctrl && k.name === 'c') { setRaw(false); out(); process.exit(0); } res(k ?? { name: s, sequence: s }); }); });

// Arrow-key menu. items: [{ label, hint?, value, note? }]. Returns value or null (Esc / q).
async function menu(render, items, { start = 0, hotkeys = {} } = {}) {
  let i = start;
  for (;;) {
    clear();
    const lw = Math.max(16, ...items.map((it) => vlen(it.label))) + 2;
    render(items.map((it, j) => {
      const n = j < 9 ? String(j + 1) : ' ';
      const body = `${it.icon ? it.icon + '  ' : ''}${pad(it.label, lw)}`;
      return (j === i ? SEL(` ${n}  ${body}▸`) : ` ${K.soft(n)}  ${body} `) + (it.note ? ' ' + K.soft(it.note) : '');
    }), i);
    const k = await key();
    if (k.name === 'up' || k.name === 'k') i = (i - 1 + items.length) % items.length;
    else if (k.name === 'down' || k.name === 'j' || k.name === 'tab') i = (i + 1) % items.length;
    else if (k.name === 'return') return items[i].value;
    else if (k.name === 'escape' || k.name === 'q' || k.name === 'backspace') return null;
    else if (hotkeys[k.name] !== undefined) return hotkeys[k.name];
    else { const n = Number(k.sequence); if (n >= 1 && n <= items.length) return items[n - 1].value; }
  }
}

// One line of text. hidden: shows • for each character.
// One input line. It never wraps: past the terminal width only the tail is shown, so a redraw always
// clears the whole line. words: N — a recovery-word prompt: the words are not shown (a count and the
// word being typed instead), and Enter (also a line break inside a paste) only submits once N words are
// in; before that it counts as a space.
// The system clipboard as text ('' when it cannot be read). Ctrl+V reaches a raw-mode terminal as a key on
// some Windows consoles instead of as pasted text, so ask() reads the clipboard itself.
function clipboard() {
  const tries = process.platform === 'win32' ? [['powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', 'Get-Clipboard -Raw']]]
    : process.platform === 'darwin' ? [['pbpaste', []]] : [['wl-paste', ['-n']], ['xclip', ['-o', '-selection', 'clipboard']], ['xsel', ['-ob']]];
  for (const [cmd, args] of tries) { try { return execFileSync(cmd, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 5000 }); } catch { /* next */ } }
  return '';
}
function clearClipboard() {
  const tries = process.platform === 'win32' ? [['powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', 'Set-Clipboard -Value $null']]]
    : process.platform === 'darwin' ? [['pbcopy', [], '']] : [['wl-copy', ['--clear']], ['xclip', ['-selection', 'clipboard', '/dev/null']]];
  for (const [cmd, args] of tries) { try { execFileSync(cmd, args, { input: '', stdio: ['pipe', 'ignore', 'ignore'], timeout: 5000 }); return true; } catch { /* next */ } }
  return false;
}
// Recovery words in any pasted text: every xchain word is 5 letters, consonant-vowel-consonant-vowel-consonant,
// so numbering ("1.", "12)"), headings and other text around them drop out. Tokens of another shape are kept
// only when nothing word-shaped is there at all (then the decoder reports them). Word-shaped tokens that are not
// in the list are kept too (a typo the decoder can fix), unless exactly 24 list words are there.
const WORD_SHAPE = /^[bdfgklmnprstvz][aeiou][bdfgklmnprstvz][aeiou][bdfgklmnprstvz]$/;
let WORDSET = null;
const pickWords = (text) => {
  WORDSET ??= new Set(wordlist());
  const t = String(text).toLowerCase().split(/[^a-z]+/).filter(Boolean);
  const shaped = t.filter((x) => WORD_SHAPE.test(x)), real = t.filter((x) => WORDSET.has(x));
  if (shaped.length > 24 && real.length === 24) return real; // a stray English word of the same shape ("paper")
  if (real.length === 48 && real.slice(0, 24).join(' ') === real.slice(24).join(' ')) return real.slice(0, 24); // pasted twice
  return shaped.length ? shaped : t;
};
function ask(q, { hidden = false, def = '', words = 0 } = {}) {
  return new Promise((res) => {
    keys(); setRaw(true); process.stdin.resume();
    let buf = '', wiped = false, timer = null;
    const nWords = () => (words ? pickWords(buf).length : buf.trim().split(/\s+/).filter(Boolean).length);
    const view = () => {
      if (hidden) return K.soft('•'.repeat(buf.length));
      if (words) {
        const last = /\s$/.test(buf) ? '' : buf.trim().split(/\s+/).pop() || '';
        return `${K.soft(`[${nWords()}/${words}]`)} ${'•'.repeat(last.length)}`;
      }
      return buf;
    };
    const show = () => {
      const lead = `  › ${q} `;
      const room = Math.max(10, (process.stdout.columns || 80) - lead.length - 2);
      let v = view();
      const plain = v.replace(/\x1b\[[0-9;]*m/g, '');
      if (plain.length > room) v = '…' + plain.slice(plain.length - room + 1);
      process.stdout.write(`\r\x1b[2K  ${K.acc('›')} ${q} ${v}${!buf && def ? K.soft(def) : ''}`);
    };
    show();
    const done = (v) => { clearTimeout(timer); process.stdin.off('keypress', on); out(); if (wiped) out(`  ${K.soft('the clipboard was cleared so the words do not stay in it')}`); res(v); };
    const on = (str, k) => {
      if (k?.ctrl && k.name === 'c') { setRaw(false); out(); process.exit(0); }
      if (k?.name === 'escape') return done(null);
      if (k?.name === 'return' || k?.name === 'enter') {
        if (words && buf.trim() && nWords() < words) { if (!/\s$/.test(buf)) buf += ' '; show(); return; }
        return done(words ? pickWords(buf).join(' ') : buf || def);
      }
      if (k?.ctrl && k.name === 'v') {
        const t = clipboard();
        if (t) {
          buf = words ? pickWords(`${buf} ${t}`).join(' ') + ' ' : buf + t.replace(/[\r\n]+/g, ' ').trim();
          if (words && clearClipboard()) wiped = true;
          if (words && nWords() === words) { show(); return done(buf); }
        }
        show(); return;
      }
      if (k?.ctrl && k.name === 'u') { buf = ''; show(); return; }
      if (k?.name === 'backspace') buf = buf.slice(0, -1);
      else if (str && !k?.ctrl && !k?.meta && str >= ' ') buf += words ? str.replace(/[\r\n\t]+/g, ' ') : str;
      show();
      clearTimeout(timer);
      if (words) { WORDSET ??= new Set(wordlist()); const w = pickWords(buf); if (w.length === words && w.every((x) => WORDSET.has(x))) timer = setTimeout(() => done(w.join(' ')), 300); }
    };
    process.stdin.on('keypress', on);
  });
}
const pause = async (msg = 'press any key') => { out(`\n  ${K.soft(msg)}`); await key(); };
async function yesNo(q) { out(`  ${q} ${K.soft('[y/n]')}`); for (;;) { const k = await key(); if (k.name === 'y') return true; if (k.name === 'n' || k.name === 'escape') return false; } }

// ───────────── storage ─────────────
function loadCfg() {
  try { return { nodes: DEFAULT_NODES, wallets: [], current: null, ...JSON.parse(readFileSync(CFG_FILE, 'utf8')) }; } catch { return { nodes: DEFAULT_NODES, wallets: [], current: null }; }
}
function saveCfg(c) { mkdirSync(HOME, { recursive: true }); writeFileSync(CFG_FILE, JSON.stringify(c, null, 1)); }
const walletFile = (name) => join(HOME, 'wallets', `${name}.json`);
function saveWallet(name, blob) {
  mkdirSync(join(HOME, 'wallets'), { recursive: true });
  // readable by its owner only, and written whole: a power cut leaves the old file or the new one, never half a wallet
  const tmp = `${walletFile(name)}.${process.pid}.new`;
  rmSync(tmp, { force: true });
  writeFileSync(tmp, JSON.stringify(blob), { mode: 0o600, flag: 'wx', flush: true });
  renameSync(tmp, walletFile(name));
}

let cfg = loadCfg();
// Spare nodes: public APIs the network told us about (GET /nodes). Asked only after every node you set has failed,
// so the wallet keeps working if its usual node or site is gone. They cannot touch your coins — every transfer is
// signed here — but a dishonest one could show wrong figures: the status bar always names the node that answered.
const allNodes = () => [...new Set([...cfg.nodes, ...(cfg.spare ?? [])])];
let chain = new XChain({ nodes: allNodes(), timeoutMs: 15_000 });
let acct = null; // the open Account
const trust = makeTrust({ nodes: () => allNodes(), cfg: () => cfg, saveCfg: (c) => { cfg = c; saveCfg(c); }, home: HOME, isDefault: () => cfg.nodes.every((n) => DEFAULT_NODES.includes(n)) });
// Light client: validator signatures checked on this computer (app/cc-light.mjs).
const certCache = new Map(); // /cert/h answers never change
async function lightGet(path) {
  if (certCache.has(path)) return certCache.get(path);
  let last;
  for (const n of trust.usable()) {
    try {
      let r;
      // a node limits requests per second: wait and try again (Retry-After, else a growing pause)
      for (let k = 0; ; k++) {
        r = await fetch(n + path, { signal: AbortSignal.timeout(20_000) });
        if (r.status !== 429 || k >= 6) break;
        await new Promise((ok) => setTimeout(ok, (Number(r.headers.get('retry-after')) || 0) * 1000 || 300 * 2 ** k));
      }
      if (r.status === 404) return { __status: 404 };
      if (r.ok && path.startsWith('/cert/')) { const j = await r.json(); if (certCache.size > 500) certCache.clear(); certCache.set(path, j); return j; }
      if (r.ok) return await r.json();
      last = new Error(`HTTP ${r.status}`);
    } catch (e) { last = e; }
  }
  throw new Error(`no node answered (${last?.message ?? 'no nodes'})`);
}
const light = makeLight({ home: HOME, net: () => trust.expected() ?? '', get: lightGet });
const certLine = (r) => r.old ? K.soft(r.note) : `seal #${r.h.toLocaleString('en-US')} signed by ${r.signers}/${r.of} validators · ${r.pct}% of stake · signatures checked here`;
// "is it really final": the certificate of the seal that holds the action, checked on this PC
async function lightCheck(id, { quiet = false } = {}) {
  try {
    const r = await light.action(id);
    if (!r.final) { if (!quiet) out(`  ${K.soft('·')} not sealed yet (${r.state})`); return null; }
    out(`  ${r.old ? K.soft('·') : K.green('✓')} ${certLine(r)}`);
    return r;
  } catch (e) { out(`  ${K.red('✗')} certificate: ${e.message}`); return false; }
}
// After a survey: talk only to nodes of the pinned network.
function useGoodNodes() { const u = trust.usable(); if (u.length && u.length !== chain.nodes.length) chain = new XChain({ nodes: u, timeoutMs: 15_000 }); }
const setNodes = (nodes) => { cfg.nodes = nodes; saveCfg(cfg); chain = new XChain({ nodes: trust.usable(), timeoutMs: 15_000 }); };
let learned = false;
async function learnNodes(from) {
  if (learned) return;
  learned = true;
  try {
    const r = await fetch(from + '/nodes', { signal: AbortSignal.timeout(6000) });
    if (!r.ok) return;
    const { nodes } = await r.json();
    const ok = (Array.isArray(nodes) ? nodes : []).filter((u) => typeof u === 'string' && /^https:\/\/[a-z0-9.-]{3,100}(:\d{1,5})?$/i.test(u) && !cfg.nodes.includes(u));
    if (!ok.length) return;
    cfg.spare = [...new Set([...ok, ...(cfg.spare ?? [])])].slice(0, 16);
    saveCfg(cfg);
    chain = new XChain({ nodes: trust.usable(), timeoutMs: 15_000 });
  } catch { /* the next run tries again */ }
}

// ───────────── chain helpers ─────────────
const sum = (list) => list.reduce((n, [a, b]) => n + b - a + 1, 0);
async function snapshot() {
  const a = acct.address;
  const [acc, stats, hist] = await Promise.all([chain.account(a).catch(() => null), getJson('/stats').catch(() => null), chain.history(a, { limit: 6 }).catch(() => null)]);
  const un = acc?.raw?.unspent ?? [];
  const free = un.filter((u) => u.final && !u.lock && !u.maturing).reduce((n, u) => n + sum(u.ranges), 0);
  const staked = un.filter((u) => u.lock).reduce((n, u) => n + sum(u.ranges), 0);
  const pending = un.filter((u) => !u.final).reduce((n, u) => n + sum(u.ranges), 0);
  return { acc, nick: acc?.nick ?? null, free, staked, pending, total: free + staked + pending, stats, hist: Array.isArray(hist) ? hist : hist?.items ?? [] };
}
async function getJson(path) {
  for (const n of trust.usable()) { try { const r = await fetch(n + path, { signal: AbortSignal.timeout(10_000) }); if (r.ok) { learnNodes(n); return { ...(await r.json()), __node: n }; } } catch { /* next */ } }
  throw new Error('no node answered');
}
async function work(label, fn) {
  const t0 = Date.now();
  const spin = '⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏';
  let k = 0, tries = 0;
  const live = (s) => (sink ? sink.spin(s) : process.stdout.write(`\r\x1b[2K${s}`));
  const done = (s) => { if (sink) { sink.spin(''); sink.line(s); } else process.stdout.write(`\r\x1b[2K${s}\n`); };
  const iv = setInterval(() => live(`  ${K.acc(spin[k++ % spin.length])} ${label}${tries ? K.soft(` · proof of work ${tries.toLocaleString('en-US')}`) : ''}`), 90);
  try { const r = await fn((t) => { tries = t; }); clearInterval(iv); done(`  ${K.green('✓')} ${label} ${K.soft(`${((Date.now() - t0) / 1000).toFixed(1)} s`)}`); return r; }
  catch (e) { clearInterval(iv); done(`  ${K.red('✗')} ${label}: ${e.message}${e.detail && e.detail !== e.message ? K.soft(` (${e.detail})`) : ''}`); throw e; }
}
const sealed = (id) => work('waiting for a seal', () => chain.waitFinal(id, { timeoutMs: 120_000 }));
// After a seal: ask every node of the network whether it is final there too.
async function crossFinal(id) {
  const f = await trust.final(id).catch(() => null);
  if (!f) return;
  const h = f.groups.find((g) => g.value.state === 'final')?.value.h;
  out(`  ${f.fin === f.asked ? K.green('✓') : K.red('✗')} ${f.note}${h ? K.soft(` · seal #${h.toLocaleString('en-US')}`) : ''}`);
  if (f.fin !== f.asked) out(`  ${K.red('!')} not every node has it final yet: run ${K.b(`check ${id.slice(0, 16)}`)} in a minute`);
  await lightCheck(id, { quiet: true });
}
// Pay: the recipient is resolved on every node (they must agree), the wallet writes a receipt, then waits for the seal
// and checks it on every node. confirm(): a last look before signing (null = no question).
async function pay({ to, units, hold = 0, pick = null, memo = null, confirm = null }) {
  const r0 = await work(`checking ${to}`, () => trust.resolve(to));
  out(`  ${K.soft('to')} ${isAddress(to) ? '' : to + ' → '}${r0.address} ${K.soft(`(${r0.note})`)}`);
  if (r0.address === acct.address) throw new Error('this is your own address');
  if (confirm && !(await confirm(r0.address))) { out(K.soft('  cancelled, nothing was signed')); return null; }
  const r = await work(`send ${xpc(units)} XPC`, (p) => chain.send(acct, r0.address, { units }, { hold, pick, memo, onProgress: p }));
  trust.receipt({ id: r.id, from: acct.address, to: r0.address, label: to, units, memo, hold });
  out(`  id ${r.id}`);
  if (hold) { out(K.soft(`  undo window ${fmtDur(hold)}: undo ${r.id.slice(0, 16)}…`)); return r; }
  await sealed(r.id);
  await crossFinal(r.id);
  return r;
}
const toUnits = (s) => { try { return parseXPC(String(s).replace(/xpc$/i, '').trim()); } catch { return null; } };
// "1-500, 900, 1200-1300" → [[1,500],[900,900],[1200,1300]]
function parseRanges(s) {
  const out2 = [];
  for (const part of String(s).split(/[\s,]+/).filter(Boolean)) {
    const m = part.replace(/^#/, '').match(/^(\d+)(?:-(\d+))?$/);
    if (!m) return null;
    const a = Number(m[1]), b = Number(m[2] ?? m[1]);
    if (!Number.isSafeInteger(a) || !Number.isSafeInteger(b) || b < a) return null;
    out2.push([a, b]);
  }
  return out2.length ? out2 : null;
}
const fmtRanges = (rs) => rs.map(([a, b]) => (a === b ? `#${a}` : `#${a}–${b}`)).join(', ');
// "30s" "5m" "2h" "1d" → ms
function parseDur(s) { const m = String(s).trim().match(/^(\d+(?:\.\d+)?)\s*(s|m|h|d)?$/i); if (!m) return null; const k = { s: 1e3, m: 6e4, h: 36e5, d: 864e5 }[(m[2] || 's').toLowerCase()]; return Math.round(Number(m[1]) * k); }
const fmtDur = (ms) => (ms >= 864e5 ? `${+(ms / 864e5).toFixed(1)} d` : ms >= 36e5 ? `${+(ms / 36e5).toFixed(1)} h` : ms >= 6e4 ? `${+(ms / 6e4).toFixed(1)} min` : `${Math.round(ms / 1e3)} s`);

// ───────────── opening a wallet ─────────────
async function openWallet() {
  for (;;) {
    const ws = cfg.wallets;
    const items = [...ws.map((w) => ({ icon: '◉', label: w.name, note: shortA(w.address), desc: `unlock with your password · ${shortA(w.address)}`, value: { open: w } })),
      { icon: '+', label: 'Create a new wallet', desc: '24 recovery words, then a password', value: 'new' }, { icon: '↺', label: 'Restore from 24 words', desc: 'type your recovery words', value: 'words' },
      { icon: '▣', label: 'Import a key file (.xkey)', desc: 'a key file saved from the site or another app', value: 'file' }, { icon: '×', label: 'Quit', desc: 'leave the app', value: 'quit' }];
    setRaw(false);
    let st = null; const look = async () => { st = await getJson('/stats').catch(() => null); };
    await look();
    const v = await menuScreen({
      title: 'WALLETS', version: VERSION, menuTitle: 'START', items, every: 15_000, tick: look,
      keys: [['↑↓', 'MOVE'], ['1-9', 'JUMP'], ['⏎', 'CHOOSE'], ['Q', 'QUIT']],
      side: () => [[[`wallet · v${VERSION}`, 't3']], [], [['signatures', 't3']], [['ML-DSA-87 + Ed25519', 't3']]],
      left: () => [
        { title: 'THIS COMPUTER', lines: [[['keys     ', 't3'], [HOME.replace(homedir(), '~').replace(/\\/g, '/'), 't1']], [['wallets  ', 't3'], [String(ws.length), 't1']],
          [['locked   ', 't3'], ['with your password', 't2']]] },
      ],
      right: () => [
        { title: 'NETWORK', tag: st ? '● LIVE' : '○ OFFLINE', tagSt: st ? 'ok' : 'bad', lines: st ? [
          [['seal     ', 't3'], ['#' + st.height.toLocaleString('en-US'), 't1b'], [`  ${ago(st.lastSeal.time)} ago`, 't2']], [['chain    ', 't3'], [st.main ? 'mainnet' : 'testnet', 't1']],
          [['nodes    ', 't3'], [`${st.validators} validators`, 't2']], [['node     ', 't3'], [String(st.__node).replace(/^https?:\/\//, ''), 't2']]] : [[['no node answered yet', 't3']], [['you can still open a wallet', 't3']]] },
      ],
    });
    if (v === null || v === 'quit') process.exit(0);
    try {
      if (v.open) {
        const pw = await ask(`password for ${v.open.name}:`, { hidden: true });
        if (pw === null) continue;
        acct = await Account.unlock(JSON.parse(readFileSync(walletFile(v.open.name), 'utf8')), pw);
        cfg.current = v.open.name; saveCfg(cfg); return;
      }
      if (v === 'new') { await newWallet(); if (acct) return; }
      if (v === 'words') {
        const w = await ask('24 words:', { words: 24 }); if (!w) continue;
        const tk = String(w).toLowerCase().split(/[^a-z]+/).filter(Boolean); WORDSET ??= new Set(wordlist());
        const off = tk.map((x, i) => (WORDSET.has(x) ? 0 : i + 1)).filter(Boolean);
        if (tk.length !== 24 || off.length > 1) { out(`  ${K.red('✗')} read ${tk.length} words, ${tk.length - off.length} of them from the xchain list${off.length ? `; not in the list: word ${off.slice(0, 12).join(', ')}${off.length > 12 ? ' …' : ''}` : ''}`); out(K.soft('    xchain words are 5 letters (like bomit, sepoz). Other words — BIP-39 from another wallet, a heading — are not xchain words.')); await pause(); continue; }
        const r = await Account.fromWords(w);
        if (r.fixed?.length) out(`  ${K.yellow('!')} fixed a typo: ${r.fixed.map((f) => `${f.was} → ${f.now}`).join(', ')}`);
        await keep(r.account); return;
      }
      if (v === 'file') {
        const p = await ask('path to the .xkey file:'); if (!p) continue;
        const pw = await ask('key file password:', { hidden: true });
        await keep(await Account.fromKeyFile(readFileSync(p.replace(/^"|"$/g, ''), 'utf8'), pw)); return;
      }
    } catch (e) { out(`  ${K.red('✗')} ${e.message}`); await pause(); }
  }
}
async function newWallet() {
  const a = await Account.create();
  clear();
  const words = a.words();
  const rows = [];
  for (let i = 0; i < 24; i += 4) rows.push(words.slice(i, i + 4).map((w, j) => `${K.soft(padL(String(i + j + 1), 2))} ${pad(K.b(w), 12)}`).join('  '));
  out(box([K.yellow('Write these 24 words on paper. They are the ONLY way back into the wallet.'), K.yellow('If you lose them, the wallet and its XPC are lost. Nobody can get them back for you.'), '', ...rows, '', `address  ${a.address}`],
    { title: 'new wallet · recovery words', hint: 'write them down, then press any key' }));
  await key();
  const n = Math.floor(Math.random() * 24);
  const chk = await ask(`check: word number ${n + 1}?`);
  if (String(chk).trim().toLowerCase() !== words[n]) { out(`  ${K.red('✗')} that is not word ${n + 1}. Start again and write them down carefully.`); await pause(); return; }
  await keep(a);
}
async function keep(a) {
  const name = (await ask('a name for this wallet:', { def: `wallet${cfg.wallets.length + 1}` }))?.trim().replace(/[^\w-]/g, '') || `wallet${cfg.wallets.length + 1}`;
  let pw;
  for (;;) {
    pw = await ask('a password (8+ characters):', { hidden: true });
    if (pw === null) return;
    if (pw.length < 8) { out(`  ${K.red('✗')} at least 8 characters`); continue; }
    if ((await ask('the same password again:', { hidden: true })) === pw) break;
    out(`  ${K.red('✗')} the two do not match`);
  }
  saveWallet(name, await a.lock(pw));
  cfg.wallets = [...cfg.wallets.filter((w) => w.name !== name), { name, address: a.address }];
  cfg.current = name; saveCfg(cfg);
  acct = a;
}

// the lines right of the logo on the home screen
const homeSide = (s, err) => [[[`wallet · v${VERSION}`, 't3']], [], s?.stats ? [['● ', 'ok'], ['LIVE ', 't1b'], [s.stats.main ? 'mainnet' : 'testnet', 't2']] : [['○ ', 'bad'], ['OFFLINE', 't1b']],
  [[s?.stats ? `seal #${s.stats.height.toLocaleString('en-US')} · ${ago(s.stats.lastSeal.time)} ago` : cut(err || 'no node answered', 34), 't3']], [[chain.nodes[0].replace(/^https?:\/\//, ''), 't3']]];

// ───────────── screens (simple mode) ─────────────
async function home({ back = false } = {}) {
  let snap = null, err = '';
  const refresh = async () => { try { snap = await snapshot(); err = ''; } catch (e) { err = e.message; } };
  await refresh();
  const items = [
    { icon: '↗', label: 'Send XPC', desc: 'pay an @nick or an x… address · timer · exact unit numbers', value: send },
    { icon: '↙', label: 'Receive', desc: 'your address and nick to share', value: receive },
    { icon: '⇄', label: 'Shared payments', desc: 'collect together · refund to all if time runs out', value: splitsScreen },
    { icon: '▤', label: 'Messages', desc: 'end-to-end encrypted, post-quantum', value: messages },
    { icon: '◆', label: 'Tokens', desc: 'tokens you hold, send or retire them', value: tokens },
    { icon: '≡', label: 'History', desc: 'everything in and out, sealed or waiting', value: history },
    { icon: '↶', label: 'Undo a transfer', desc: 'take back a payment sent with a timer', value: undoScreen },
    { icon: '◎', label: 'Settings', desc: 'nodes, wallets, recovery words', value: settings },
    { icon: '›', label: 'Expert mode', desc: 'type commands, Tab completes', value: 'expert' },
    { icon: '×', label: 'Lock & quit', desc: 'forget the key in memory and leave', value: 'quit' },
  ];
  let at = 0;
  for (;;) {
    setRaw(false);
    const v = await menuScreen({
      title: 'WALLET', version: VERSION, items, start: at, hotkeys: { r: 'refresh', e: 'expert' }, every: 15_000, tick: refresh,
      keys: [['↑↓', 'MOVE'], ['1-9', 'JUMP'], ['⏎', 'OPEN'], ['E', 'EXPERT'], ['R', 'REFRESH'], ['Q', back ? 'BACK' : 'LOCK']],
      side: () => homeSide(snap, err),
      left: () => {
        const s = snap, name = s?.nick ? '@' + s.nick : 'no nick yet', half = Math.ceil(acct.address.length / 2);
        const k = s && s.total ? Math.round((s.free / s.total) * 26) : 0;
        return [
          { title: 'BALANCE', tag: 'XPC', lines: [[[`${s ? xpc(s.total) : '…'} XPC`, 't1b']], [['━'.repeat(k), 't1'], ['─'.repeat(26 - k), 't3']],
            [['free    ', 't3'], [s ? xpc(s.free) : '—', 't1']], [['staked  ', 't3'], [s ? xpc(s.staked) : '—', 't2']], ...(s?.pending ? [[['incoming ', 't3'], [xpc(s.pending), 't2']]] : [])] },
          { title: 'YOU', tag: 'keys: this computer', lines: [[[name, 't1b']], [[acct.address.slice(0, half), 't3']], [[acct.address.slice(half), 't3']]] },
        ];
      },
      right: () => {
        const s = snap, st = s?.stats;
        const rec = (s?.hist ?? []).slice(0, 8).map((x) => {
          const inn = x.dir === 'in';
          const who = inn ? (x.fromNick ? '@' + x.fromNick : x.kind === 'reward' ? 'reward' : shortA(x.from)) : (x.toNick ? '@' + x.toNick : shortA(x.to));
          return [[inn ? '↓ ' : '↑ ', inn ? 't1b' : 't3'], [padL((inn ? '+' : '−') + xpc(x.amount), 13), inn ? 't1b' : 't1'], ['  ' + pad(cut(who, 16), 16), 't2'], [padL(ago(x.time), 5), 't3']];
        });
        return [
          { title: 'NETWORK', tag: st ? '● LIVE' : '○ OFFLINE', tagSt: st ? 'ok' : 'bad', lines: st ? [
            [['seal     ', 't3'], ['#' + st.height.toLocaleString('en-US'), 't1b'], [`  ${ago(st.lastSeal.time)} ago`, 't2']],
            [['chain    ', 't3'], [st.main ? 'mainnet' : 'testnet', 't1']], [['nodes    ', 't3'], [`${st.validators ?? '—'} validators`, 't2']],
            [['holders  ', 't3'], [String(st.holders ?? '—'), 't2']], [['node     ', 't3'], [chain.nodes[0].replace(/^https?:\/\//, ''), 't2']]] : [[[err || 'no node answered', 't3']], [['settings → nodes', 't3']]] },
          { title: 'RECENT', tag: rec.length ? `${rec.length} latest` : '', lines: rec.length ? rec : [[['nothing yet', 't3']]] },
        ];
      },
    });
    if (v === null && back) return;
    if (v === null || v === 'quit') { acct = null; clear(); out(K.soft('  locked. bye.')); process.exit(0); }
    if (v === 'refresh') { await refresh(); continue; }
    if (v === 'expert') { setRaw(false); await expert(); continue; }
    at = items.findIndex((it) => it.value === v);
    clear();
    try { await v(); } catch (e) { out(`  ${K.red('✗')} ${e.message}`); await pause(); }
    await refresh();
  }
}
const screen = (title, rows, hint = 'esc back') => { clear(); out(box(rows, { title, hint })); out(); };

async function send() {
  screen('send XPC', [K.soft('To an @nick or an x… address. Every XPC unit has its own number: you can let the app pick,'), K.soft('or choose exactly which numbers to send. An undo window lets you take it back before it lands.')]);
  const to = await ask('to (@nick or x…):'); if (!to) return;
  const found = await work(`checking ${to} on every node`, () => trust.resolve(to));
  const addr = found.address;
  out(`  ${K.soft(found.note)}`);
  const amt = await ask('amount, XPC:'); if (!amt) return;
  const units = toUnits(amt); if (!units) throw new Error('amount: a number like 2.5');
  const how = await menu((rows) => { clear(); out(box([`${K.b(xpc(units))} XPC → ${to}`, '', K.soft('Which numbered units?'), ...rows], { title: 'send · units', hint: '↑↓ · enter' })); },
    [{ label: 'Let the app pick', value: 'auto', note: 'the lowest free numbers' }, { label: 'Choose the numbers', value: 'pick', note: 'e.g. 1-500, 900' }]);
  if (how === null) return;
  let pick = null;
  if (how === 'pick') {
    const free = await chain.freeUnits(acct.address);
    clear(); out(box([K.soft('Your free units (1 XPC = 1000 units):'), ...free.slice(0, 12).map((u) => `  ${fmtRanges(u.ranges)}`), free.length > 12 ? K.soft(`  … ${free.length - 12} more`) : ''], { title: 'your numbered units' }));
    const r = parseRanges(await ask(`which ${units.toLocaleString('en-US')} units (ranges):`));
    if (!r) throw new Error('ranges like 1-500, 900, 1200-1299');
    if (sum(r) !== units) throw new Error(`these are ${sum(r)} units, the amount is ${units}`);
    pick = r;
  }
  const holdV = await menu((rows) => { clear(); out(box([K.soft('Undo window: the payment waits this long, and you can take it back meanwhile.'), ...rows], { title: 'send · timer', hint: '↑↓ · enter' })); },
    [{ label: 'Instant', value: 0 }, { label: '30 seconds', value: 30e3 }, { label: '5 minutes', value: 3e5 }, { label: '1 hour', value: 36e5 }, { label: 'Custom…', value: 'custom', note: 'up to 24 h' }]);
  if (holdV === null) return;
  let hold = holdV;
  if (holdV === 'custom') { hold = parseDur(await ask('timer (30s, 10m, 2h):')); if (hold === null || hold > 864e5) throw new Error('a time up to 24 h'); }
  const memo = (await ask('note (optional, enter to skip):')) || null;
  clear();
  out(box([`${K.soft('to     ')} ${to} ${K.soft(shortA(addr))}`, `${K.soft('amount ')} ${K.b(xpc(units))} XPC`, `${K.soft('units  ')} ${pick ? fmtRanges(pick) : 'picked by the app'}`, `${K.soft('timer  ')} ${hold ? `${fmtDur(hold)} undo window` : 'instant'}`, ...(memo ? [`${K.soft('note   ')} ${memo}`] : [])], { title: 'confirm', hint: 'y send · n cancel' }));
  if (!(await yesNo('Send?'))) return;
  const r = await work('signing (Ed25519 + ML-DSA-87)', (p) => chain.send(acct, addr, { units }, { hold, memo, pick, onProgress: p }));
  trust.receipt({ id: r.id, from: acct.address, to: addr, label: to, units, memo, hold });
  if (hold) {
    out(`\n  ${K.acc('')} undo window open for ${fmtDur(hold)}. Press ${K.b('u')} to undo, any other key to leave it.`);
    const k = await key();
    if (k.name === 'u') { const u = await work('undoing', (p) => chain.undo(acct, r.id, { onProgress: p })); out(`  ${K.green('↩')} undone ${K.soft(u.id.slice(0, 12))}`); await pause(); return; }
    out(`  ${K.soft('it lands when the timer ends · id')} ${r.id.slice(0, 16)}…`); await pause(); return;
  }
  await sealed(r.id);
  await crossFinal(r.id);
  out(`  ${K.green('✓')} sent ${xpc(units)} XPC to ${to}`); await pause();
}

async function receive() {
  const s = await snapshot();
  screen('receive', [`${K.soft('nick    ')} ${s.nick ? K.b('@' + s.nick) : K.soft('none — a nick is easier to share (Settings)')}`, `${K.soft('address ')} ${K.b(acct.address)}`, '', K.soft('Anyone can pay you with either. Payment link:'), `xchain:pay?to=${acct.address}`]);
  await pause();
}

async function history() {
  const h = await chain.history(acct.address, { limit: 30 });
  const items = h.items ?? h;
  screen('history', items.length ? items.map((x) => {
    const inn = x.dir === 'in';
    const who = inn ? (x.fromNick ? '@' + x.fromNick : x.kind === 'reward' ? 'reward' : shortA(x.from)) : (x.toNick ? '@' + x.toNick : shortA(x.to));
    return `${K.soft(pad(new Date(x.time).toLocaleString('en-GB').slice(0, 17), 18))}${inn ? K.green('↓ +') : K.red('↑ −')}${pad(xpc(x.amount), 12)} ${pad(cut(who, 16), 16)} ${K.soft(x.state)}${x.memo ? K.soft(' · ' + cut(x.memo, 20)) : ''}`;
  }) : [K.soft('Nothing yet.')]);
  await pause();
}

async function undoScreen() {
  screen('undo a transfer', [K.soft('A transfer sent with a timer can be taken back until it is sealed.'), K.soft('Paste its id (shown after sending; also in History).')]);
  const id = await ask('transfer id:'); if (!id) return;
  const r = await work('undoing', (p) => chain.undo(acct, id.trim(), { onProgress: p }));
  await sealed(r.id); out(`  ${K.green('↩')} undone`); await pause();
}

// ───────────── shared payments ─────────────
const STATUS = { open: K.acc('OPEN'), done: K.green('PAID'), cancelled: K.soft('CANCELLED'), expired: K.yellow('EXPIRED · REFUNDED') };
const nm = (p) => (p?.nick ? '@' + p.nick : shortA(p?.address));
function splitRows(s) {
  const rows = [`${K.b(xpc(s.goal))} XPC → ${nm(s.to)}   ${STATUS[s.status] ?? s.status}`, `${bar(s.total, s.goal, 30)} ${xpc(s.total)} / ${xpc(s.goal)}`,
    K.soft(`${s.memo ? s.memo + ' · ' : ''}until ${new Date(s.until).toLocaleString('en-GB')} · by ${nm(s.creator)}`)];
  if (s.parts) for (const p of s.parts) rows.push(`  ${p.paid ? K.green('●') : K.soft('○')} ${pad(nm(p), 18)} ${padL(xpc(p.amount), 12)} XPC  ${p.paid ? K.green('paid') : K.soft('not yet')}`);
  else for (const p of s.paid) rows.push(`  ${K.green('●')} ${pad(nm(p), 18)} ${padL(xpc(p.amount), 12)} XPC`);
  rows.push(K.soft(`id ${s.id}`));
  return rows;
}
async function splitsScreen() {
  for (;;) {
    const list = await chain.splits({ who: acct.address, limit: 30 });
    const items = [{ label: 'New shared payment', value: 'new' }, { label: 'Open one by id', value: 'id' },
      ...list.map((s) => ({ label: `${xpc(s.goal)} → ${cut(nm(s.to), 12)}`, note: `${strip(STATUS[s.status] ?? s.status)} · ${xpc(s.total)}/${xpc(s.goal)}`, value: s }))];
    const v = await menu((rows) => out(box([K.soft('Collect XPC together. The chain holds what is paid; at the goal it goes to the recipient at once.'), K.soft('If time runs out first, everyone is refunded automatically.'), '---', ...rows], { title: 'shared payments', hint: '↑↓ · enter · esc back' })), items);
    if (v === null) return;
    try {
      if (v === 'new') await newSplit();
      else if (v === 'id') { const id = await ask('payment id:'); if (id) await splitDetail(await chain.split(id.trim())); }
      else await splitDetail(v);
    } catch (e) { out(`  ${K.red('✗')} ${e.message}`); await pause(); }
  }
}
async function splitDetail(s) {
  const me = acct.address;
  const mine = s.parts?.find((p) => p.address === me);
  const open = s.status === 'open' && s.until > Date.now();
  const acts = [];
  if (open && mine && !mine.paid) acts.push({ label: `Pay my part · ${xpc(mine.amount)} XPC`, value: 'pay' });
  if (open && !s.parts) acts.push({ label: 'Chip in', value: 'chip', note: `up to ${xpc(s.goal - s.total)}` });
  if (open && s.creator.address === me) acts.push({ label: 'Cancel · refund everyone', value: 'cancel' });
  acts.push({ label: 'Back', value: null });
  const v = await menu((rows) => out(box([...splitRows(s), '---', ...rows], { title: 'shared payment', hint: '↑↓ · enter' })), acts);
  if (!v) return;
  if (v === 'pay' || v === 'chip') {
    const n = v === 'pay' ? mine.amount : toUnits(await ask('how much, XPC:'));
    if (!n) return;
    if (!(await yesNo(`Pay ${xpc(n)} XPC into this payment?`))) return;
    const r = await work('signing', (p) => chain.chipIn(acct, s.id, n, { onProgress: p })); await sealed(r.id);
  } else if (v === 'cancel') {
    if (!(await yesNo('Cancel and refund everyone who paid?'))) return;
    const r = await work('signing', (p) => chain.cancelSplit(acct, s.id, { onProgress: p })); await sealed(r.id);
  }
  out(`  ${K.green('✓')} done`); await pause();
}
async function newSplit() {
  const mode = await menu((rows) => { clear(); out(box([K.soft('Who pays?'), ...rows], { title: 'new shared payment' })); },
    [{ label: 'A list of payers', value: 'list', note: 'each pays an exact part' }, { label: 'Anyone can chip in', value: 'open', note: 'until the goal' }]);
  if (!mode) return;
  clear();
  const to = await ask('recipient (@nick or x…):'); if (!to) return;
  const dest = await chain.resolve(to);
  let parts = null, goal;
  if (mode === 'list') {
    parts = [];
    out(K.soft('  payers one by one; empty line to finish'));
    for (;;) {
      const who = await ask(`payer ${parts.length + 1} (@nick or x…):`); if (!who) break;
      const a = toUnits(await ask(`  ${who} pays, XPC:`)); if (!a) { out(`  ${K.red('✗')} a number`); continue; }
      parts.push({ who: await chain.resolve(who), label: who, amount: a });
    }
    if (!parts.length) return;
    goal = parts.reduce((n, p) => n + p.amount, 0);
  } else { goal = toUnits(await ask('goal, XPC:')); if (!goal) return; }
  const t = parseDur(await ask('time to collect (e.g. 30m, 24h, 7d):', { def: '24h' }));
  if (!t || t < 61e3 || t > 90 * 864e5) throw new Error('from a minute to 90 days');
  const memo = (await ask('note (optional):')) || null;
  clear();
  out(box([`${K.soft('to    ')} ${to}`, `${K.soft('total ')} ${K.b(xpc(goal))} XPC`, ...(parts ? parts.map((p) => `${K.soft('      ')} ${pad(p.label, 18)} ${xpc(p.amount)} XPC`) : [`${K.soft('who   ')} anyone`]), `${K.soft('time  ')} ${fmtDur(t)}, then refunds if not complete`, ...(memo ? [`${K.soft('note  ')} ${memo}`] : [])], { title: 'confirm' }));
  if (!(await yesNo('Open it?'))) return;
  const r = await work('signing', (p) => chain.openSplit(acct, { to: dest, goal, parts: parts && parts.map(({ who, amount }) => ({ who, amount })), until: Date.now() + t, memo }, { onProgress: p }));
  await sealed(r.id);
  out(`  ${K.green('✓')} opened. Share this id with the payers:\n  ${K.b(r.id)}`); await pause();
}

// ───────────── messages ─────────────
async function messages() {
  const s = await snapshot();
  if (!s.nick) { screen('messages', [K.soft('The messenger is for accounts with a nick. Take one in Settings → Nick.')]); return pause(); }
  const me = await chain.msgKeys(acct.address).catch(() => null);
  if (!me) {
    const relays = await chain.relays();
    if (!relays.length) { screen('messages', [K.soft('No relay is open on the chain yet.')]); return pause(); }
    const rel = await menu((rows) => out(box([K.soft('Turn the messenger on: your public keys go into your profile; secret keys come from your words.'), K.soft('Pick a relay — it keeps sealed boxes and never sees who writes or what.'), '---', ...rows], { title: 'messages · turn on' })),
      relays.map((r) => ({ label: r.name, note: r.url, value: r.service })));
    if (!rel) return;
    const r = await work('publishing keys (X25519 + ML-KEM-1024)', (p) => chain.publishMsgKeys(acct, rel, { onProgress: p }));
    await sealed(r.id);
  }
  for (;;) {
    const inbox = await work('opening the mailbox', () => chain.inbox(acct)).catch(() => []);
    const v = await menu((rows) => out(box([...inbox.slice(-8).map((m) => `${K.acc(pad(m.nick ? '@' + m.nick : shortA(m.from), 14))} ${cut(m.text, W() - 24)}`), ...(inbox.length ? [] : [K.soft('No new messages.')]), '---', ...rows], { title: 'messages', tag: K.soft('end-to-end · post-quantum'), hint: '↑↓ · enter · esc back' })),
      [{ label: 'Write', value: 'write' }, { label: 'Refresh', value: 'refresh' }, ...(inbox.length ? [{ label: 'Delete read from relay', value: 'ack' }] : [])]);
    if (!v) return;
    try {
      if (v === 'write') { const to = await ask('to @nick:'); if (!to) continue; const text = await ask('message:'); if (!text) continue; await work('sealing and sending', () => chain.sendMessage(acct, to, text)); }
      if (v === 'ack') await chain.ackMessages(acct, inbox.map((m) => m.box));
    } catch (e) { out(`  ${K.red('✗')} ${e.message}`); await pause(); }
  }
}

// ───────────── tokens ─────────────
async function tokens() {
  const mine = await chain.tokensOf(acct.address).catch(() => []);
  const v = await menu((rows) => out(box([...(mine.length ? mine.map((t) => `${K.b(pad(t.label ?? t.symbol, 12))} ${padL(String((t.amount ?? t.balance) / 10 ** (t.decimals ?? 0)), 16)}  ${K.soft(t.name ?? '')}`) : [K.soft('No tokens.')]), '---', ...rows], { title: 'tokens' })),
    [{ label: 'Send a token', value: 'send' }, { label: 'Issue a token', value: 'create', note: 'deposit, refundable' }, { label: 'Back', value: null }]);
  if (v === 'send') {
    const sym = (await ask('symbol:'))?.toUpperCase(); const t = mine.find((x) => (x.label ?? x.symbol) === sym || x.symbol === sym); if (!t) throw new Error('you have no such token');
    const to = await chain.resolve(await ask('to:')); const n = Math.round(Number(await ask('amount:')) * 10 ** (t.decimals ?? 0));
    const r = await work('signing', (p) => chain.token(acct, 'send', { id: t.id, to, amount: n, memo: null }, { onProgress: p })); await sealed(r.id);
  } else if (v === 'create') {
    const symbol = (await ask('symbol (2–10 capitals):'))?.toUpperCase(); if (!symbol) return;
    const name = await ask('name:'); const decimals = Number(await ask('decimals 0–8:', { def: '0' })); const supply = Math.round(Number(await ask('initial supply:')) * 10 ** decimals);
    const pad0 = await chain.padInfo(acct.address);
    if (!(await yesNo(`Issue ${symbol}? Locks ${xpc(pad0.deposits.token)} XPC (refundable) + 10 XPC fee`))) return;
    const r = await work('signing', (p) => chain.token(acct, 'create', { symbol, name, decimals, supply, max: null, mintable: true }, { onProgress: p })); await sealed(r.id);
  } else return;
  out(`  ${K.green('✓')} done`); await pause();
}

// ───────────── settings ─────────────
async function settings() {
  for (;;) {
    const v = await menu((rows) => out(box([`${K.soft('nodes  ')} ${cfg.nodes.join(', ')}`, `${K.soft('home   ')} ${HOME}`, '---', ...rows], { title: 'settings' })),
      [{ label: 'Take a nick', value: 'nick' }, { label: 'Nodes', value: 'nodes', note: 'which nodes to use' }, { label: 'Show my 24 words', value: 'words' }, { label: 'Back', value: null }]);
    if (!v) return;
    try {
      if (v === 'nick') {
        const n = (await ask('nick (a-z, 0-9, _):'))?.replace(/^@/, '').toLowerCase(); if (!n) continue;
        const st = await chain.nickStatus(n); if (st.status !== 'free') throw new Error(`@${n} is ${st.status}`);
        if (!(await yesNo(`Take @${n} for ${xpc(st.price)} XPC?`))) continue;
        const r = await work('signing', (p) => chain.claimNick(acct, n, { onProgress: p })); await sealed(r.id); out(`  ${K.green('✓')} you are @${n}`); await pause();
      }
      if (v === 'nodes') {
        const u = await ask('nodes, comma separated (https://…):', { def: cfg.nodes.join(',') });
        const list = u.split(',').map((x) => x.trim().replace(/\/+$/, '')).filter((x) => /^https?:\/\//.test(x));
        if (list.length) setNodes(list);
      }
      if (v === 'words') {
        if (!(await yesNo('Show the words on screen? Make sure nobody is looking.'))) continue;
        const w = acct.words(); clear(); out(box([...Array.from({ length: 6 }, (_, i) => w.slice(i * 4, i * 4 + 4).map((x, j) => `${K.soft(padL(String(i * 4 + j + 1), 2))} ${pad(x, 12)}`).join('  '))], { title: '24 words' })); await pause();
      }
    } catch (e) { out(`  ${K.red('✗')} ${e.message}`); await pause(); }
  }
}

// ───────────── expert mode: commands ─────────────
const HELP = [
  ['balance', 'free / staked / incoming XPC'], ['send <to> <xpc> [--hold 30s] [--units 1-500,900] [--memo "…"]', 'pay; --units picks the exact numbers'],
  ['undo <id>', 'take back a transfer sent with --hold'], ['units', 'your free numbered units'], ['history [n]', 'last n transfers'],
  ['split new <to> --parts @a:100,@b:100 | --goal 300 [--time 24h] [--memo "…"]', 'open a shared payment'], ['split pay <id> [xpc]', 'pay your part / chip in'],
  ['split cancel <id>', 'cancel, refund everyone'], ['split list | split show <id>', 'your shared payments'],
  ['msg inbox | msg send <@nick> <text>', 'end-to-end messages'],
  ['nick <name>', 'take a nick'], ['info', 'network facts'], ['node list | node add <url> | node rm <url> | node forget', 'nodes this app uses (+ spares learned from the network)'],
  ['address', 'your address'],
  ['', 'TRUST'], ['doctor', 'check this copy, crypto, wallet files, every node, the clock'], ['receipts [n]', 'payments sent from this wallet (kept on this PC)'],
  ['check <id>', 'is it final — every node, and the validator signatures checked here'], ['audit [who]', 'is every source of the balance in a certified seal (checked here)'], ['send … --yes', 'skip the last look before signing (one-shot mode)'],
  ['', 'APP'], ['verify <file> <manifest>', 'is a copy of this app genuine? (no wallet needed)'], ['help', 'this list'], ['clear', 'clear the terminal (command center)'], ['menu', 'the classic arrow-key screens'], ['exit', 'leave expert mode / lock and quit'],
];
HELP.splice(0, 0, ['', 'WALLET']); HELP.push(...HELP2);
const CMDS = ['balance', 'send', 'undo', 'units', 'history', 'split', 'msg', 'token', 'nick', 'info', 'node', 'address', 'doctor', 'receipts', 'check', 'audit', ...CMDS2, 'help', 'exit'];
const SUB = { split: ['new', 'pay', 'cancel', 'list', 'show'], msg: ['inbox', 'send'], node: ['list', 'add', 'rm', 'forget'], ...SUB2 };
let jsonOut = false;
let oneShot = false; // xchain <command> … (not the command center or expert mode)
const extra = extraCommands({ chain: () => chain, acct: () => acct, out, K, work: (l, f) => (jsonOut ? f(() => {}) : work(l, f)), sealed: (id) => sealed(id), yesNo: (q) => (process.stdin.isTTY ? yesNo(q) : false), pad, padL, parseDur, fmtDur, shortA, json: () => jsonOut });
function words(line) { const r = []; let m; const re = /"([^"]*)"|'([^']*)'|(\S+)/g; while ((m = re.exec(line))) r.push(m[1] ?? m[2] ?? m[3]); return r; }
function opts(args) { const o = {}, rest = []; for (let i = 0; i < args.length; i++) { if (args[i].startsWith('--')) { o[args[i].slice(2)] = args[i + 1] && !args[i + 1].startsWith('--') ? args[++i] : true; } else rest.push(args[i]); } return { o, rest }; }

async function run(line) {
  const [cmd, ...args] = words(line);
  const { o, rest } = opts(args);
  jsonOut = Boolean(o.json);
  const need = (v, what) => { if (v === undefined || v === null || v === '') throw new Error(`missing ${what} — see help`); return v; };
  switch (cmd) {
    case undefined: return;
    case 'help': {
      const w = sink?.width?.() ?? 120, cw = Math.min(64, Math.max(...HELP.map(([c]) => c.length)));
      const only = rest[0]?.toLowerCase();
      for (const [c, d] of HELP) { if (only && !(c.startsWith(only) || (!c && d.toLowerCase().includes(only)))) continue; if (!c) { out(''); out(`  ${K.b(d)}`); continue; } if (cw + d.length + 5 <= w && c.length <= cw) out(`  ${K.acc(pad(c, cw))}  ${K.soft(d)}`); else { out(`  ${K.acc(c)}`); out(`      ${K.soft(d)}`); } }
      return;
    }
    case 'address': out(acct.address); return;
    case 'balance': {
      const [s, c] = await Promise.all([snapshot(), trust.account(acct.address).catch((e) => ({ note: e.message, split: false, asked: 0 }))]);
      out(`${K.b(xpc(s.total))} XPC  ${K.soft(`free ${xpc(s.free)} · staked ${xpc(s.staked)} · incoming ${xpc(s.pending)}`)}${s.nick ? K.soft(`  @${s.nick}`) : ''}`);
      out(`  ${c.split ? K.red('✗') : c.asked > 1 ? K.green('✓') : K.soft('·')} ${c.split ? K.red(c.note) : K.soft(c.note)}`);
      return;
    }
    case 'doctor': { const n = await doctor({ chainLine: async () => chainLine(await trust.survey()), trust, out, K, pad, version: VERSION, releasePub: RELEASE_PUB, home: HOME.replace(homedir(), '~').replace(/\\/g, '/'), cfg: () => cfg, selfTest }); if (n) process.exitCode = 1; return; }
    case 'receipts': {
      const list = trust.receipts(acct?.address ?? null).slice(-(Number(rest[0]) || 20));
      if (!list.length) { out(K.soft('  no receipts yet: every payment sent from this wallet is written to ~/.xchain/receipts.jsonl')); return; }
      for (const r of list) out(`  ${new Date(r.time).toISOString().slice(0, 16).replace('T', ' ')}  -${pad(xpc(r.units), 12)} ${pad(r.label && r.label !== r.to ? r.label : shortA(r.to), 20)} ${r.id.slice(0, 16)}…${r.memo ? K.soft(`  ${r.memo}`) : ''}`);
      out(K.soft('  check one on every node: check <id>'));
      return;
    }
    case 'check': {
      let id = need(rest[0], '<id>');
      if (!/^[0-9a-f]{96}$/.test(id)) { const hit = trust.receipts().filter((r) => r.id.startsWith(id)); if (hit.length !== 1) throw new Error(hit.length ? 'more than one receipt starts like that — give more characters' : 'give the full id (or the start of one of your receipts)'); id = hit[0].id; }
      const f = await trust.final(id);
      if (jsonOut) { out(JSON.stringify(f)); return; }
      for (const g of f.groups) out(`  ${g.value.state === 'final' ? K.green('✓') : g.value.state === 'unknown' ? K.red('?') : K.soft('·')} ${pad(g.value.state, 9)}${g.value.h ? `seal #${g.value.h.toLocaleString('en-US')}  ` : ''}${K.soft(g.nodes.map(trust.host).join(', '))}`);
      for (const n of f.failed) out(`  ${K.red('✗')} ${trust.host(n)} ${K.soft('did not answer')}`);
      out(`  ${f.split ? K.red('nodes disagree') : K.soft(f.note)}`);
      await lightCheck(id);
      return;
    }
    case 'audit': {
      // every source of this account's coins: is it in a seal certified by the validators? (checked here)
      const who = rest[0] ? (await trust.resolve(rest[0])).address : need(acct?.address, 'a wallet or <who>');
      const a = await chain.account(who);
      const un = a.raw.unspent ?? [];
      let good = 0, old = 0, pend = 0, bad = 0, unk = 0, units = 0;
      const sync = await light.sync().catch((e) => e);
      if (sync instanceof Error) { out(`  ${K.red('✗')} ${sync.message}`); return; }
      for (const u of un) {
        const n = sum(u.ranges);
        if (!u.final) { pend++; continue; }
        const m = /reward for seal #(\d+)/.exec(u.from ?? '');
        try {
          const r = m ? await light.reward(u.parent, Number(m[1]), who, u.ranges) : await light.action(u.parent);
          if (r.old) old++; else if (r.final === false) { bad++; out(`  ${K.red('✗')} ${u.parent.slice(0, 16)}… the node calls it final, but no seal holds it`); } else { good++; units += n; }
        } catch (e) {
          if (e instanceof LightError) { bad++; out(`  ${K.red('✗')} ${xpc(n)} XPC from ${u.parent.slice(0, 16)}…: ${e.message}`); }
          else unk++; // the node did not answer: not a forgery, just not checked
        }
      }
      out(`  ${bad ? K.red('✗') : K.green('✓')} ${good} source${good === 1 ? '' : 's'} certified (${xpc(units)} XPC)${old ? K.soft(` · ${old} sealed before the checkpoint (cross-checked only)`) : ''}${pend ? K.soft(` · ${pend} not sealed yet`) : ''}${unk ? K.yellow(` · ${unk} not checked (node did not answer — run again)`) : ''}${bad ? K.red(` · ${bad} FAILED`) : ''}`);
      out(K.soft(`  validator sets verified from seal #${light.checkpoint()?.h.toLocaleString('en-US')} to #${light.last()?.h.toLocaleString('en-US')} · a coin spent later than a node admits is caught only by asking several nodes`));
      if (bad) process.exitCode = 1;
      return;
    }
    case 'info': { const s = await getJson('/stats'); out(`net ${s.net.slice(0, 16)}…  ${s.main ? 'main' : 'test'}  seal #${s.height}  validators ${s.validators}  holders ${s.holders}  node ${s.__node}`); return; }
    case 'units': { const f = await chain.freeUnits(acct.address); for (const u of f) out(`  ${fmtRanges(u.ranges)}  ${K.soft(`${sum(u.ranges)} units`)}`); return; }
    case 'history': { const h = await chain.history(acct.address, { limit: Number(rest[0]) || 20 }); for (const x of h.items ?? h) out(`  ${new Date(x.time).toISOString().slice(0, 19)}  ${x.dir === 'in' ? '+' : '-'}${pad(xpc(x.amount), 12)} ${pad(x.dir === 'in' ? (x.fromNick ? '@' + x.fromNick : x.from ?? x.kind) : (x.toNick ? '@' + x.toNick : x.to), 20)} ${x.state}  ${x.id.slice(0, 12)}`); return; }
    case 'send': {
      const to = need(rest[0], '<to>'); const units = toUnits(need(rest[1], '<xpc>')); if (!units) throw new Error('amount: a number');
      const hold = o.hold ? parseDur(o.hold) : 0; if (hold === null || hold > 864e5) throw new Error('--hold up to 24h (30s, 5m, 2h)');
      const pick = o.units ? parseRanges(o.units) : null; if (o.units && !pick) throw new Error('--units like 1-500,900');
      const memo = typeof o.memo === 'string' ? o.memo : null;
      // one-shot in a terminal: a last look before signing (--yes skips it; scripts without a terminal are not asked)
      const confirm = oneShot && tty && process.stdin.isTTY && !o.yes && !jsonOut
        ? async (addr) => { out(`  ${K.b(xpc(units))} XPC → ${addr}${hold ? ` · undo window ${fmtDur(hold)}` : ''}${memo ? ` · «${memo}»` : ''}`); const y = await yesNo('Sign and send?'); setRaw(false); process.stdin.pause(); return y; } : null;
      await pay({ to, units, hold, pick, memo, confirm }); return;
    }
    case 'undo': { const r = await work('undo', (p) => chain.undo(acct, need(rest[0], '<id>'), { onProgress: p })); await sealed(r.id); return; }
    case 'nick': { const n = need(rest[0], '<name>').replace(/^@/, ''); const r = await work(`claim @${n}`, (p) => chain.claimNick(acct, n, { onProgress: p })); await sealed(r.id); whoCache = n; return; }
    case 'split': {
      const sub = rest[0];
      if (sub === 'list') { for (const s of await chain.splits({ who: acct.address })) out(`  ${pad(strip(STATUS[s.status] ?? s.status), 20)} ${pad(xpc(s.total) + '/' + xpc(s.goal), 22)} → ${pad(nm(s.to), 16)} ${s.id.slice(0, 16)}…`); return; }
      if (sub === 'show') { for (const r of splitRows(await chain.split(need(rest[1], '<id>')))) out('  ' + r); return; }
      if (sub === 'pay') {
        const s = await chain.split(need(rest[1], '<id>'));
        const n = rest[2] ? toUnits(rest[2]) : s.parts?.find((p) => p.address === acct.address)?.amount;
        if (!n) throw new Error('give the amount (open payments) — or you are not on the list');
        const r = await work(`pay ${xpc(n)} XPC`, (p) => chain.chipIn(acct, s.id, n, { onProgress: p })); await sealed(r.id); return;
      }
      if (sub === 'cancel') { const r = await work('cancel', (p) => chain.cancelSplit(acct, need(rest[1], '<id>'), { onProgress: p })); await sealed(r.id); return; }
      if (sub === 'new') {
        const to = need(rest[1], '<to>');
        let parts = null, goal = null;
        if (typeof o.parts === 'string') parts = o.parts.split(',').map((x) => { const [w, a] = x.split(':'); const n = toUnits(a); if (!w || !n) throw new Error('--parts @a:100,@b:50'); return { who: w, amount: n }; });
        else goal = toUnits(need(o.goal, '--parts or --goal'));
        const t = parseDur(o.time ?? '24h'); if (!t || t < 61e3 || t > 90 * 864e5) throw new Error('--time from 1m to 90d');
        const r = await work('open shared payment', (p) => chain.openSplit(acct, { to, goal, parts, until: Date.now() + t, memo: typeof o.memo === 'string' ? o.memo : null }, { onProgress: p }));
        await sealed(r.id); out(`  id ${r.id}`); return;
      }
      throw new Error('split new | pay | cancel | list | show');
    }
    case 'msg': {
      if (rest[0] === 'inbox') { for (const m of await chain.inbox(acct)) out(`  ${K.acc(m.nick ? '@' + m.nick : shortA(m.from))}  ${m.text}`); return; }
      if (rest[0] === 'send') { await work('seal and send', () => chain.sendMessage(acct, need(rest[1], '<@nick>'), need(rest.slice(2).join(' '), '<text>'))); return; }
      throw new Error('msg inbox | msg send <@nick> <text>');
    }
    case 'node': {
      if (rest[0] === 'add') { const u = need(rest[1], '<url>').replace(/\/+$/, ''); setNodes([...new Set([...cfg.nodes, u])]); }
      else if (rest[0] === 'rm') setNodes(cfg.nodes.filter((n) => n !== rest[1]).length ? cfg.nodes.filter((n) => n !== rest[1]) : DEFAULT_NODES);
      if (rest[0] === 'forget') { cfg.spare = []; saveCfg(cfg); setNodes(cfg.nodes); }
      if (rest[0] === 'add') {
        const p = (await trust.survey({ fresh: true })).rows.find((r) => r.n === rest[1].replace(/\/+$/, ''));
        if (p && p.ok && !p.netOk) { setNodes(cfg.nodes.filter((n) => n !== p.n)); throw new Error(`${p.n} is on another network (${p.net.slice(0, 12)}…) — not added`); }
      }
      const s = await trust.survey({ fresh: true });
      for (const r of s.rows) {
        const st = !r.ok ? K.soft(`no answer (${r.err})`) : !r.netOk ? K.red('ANOTHER NETWORK — not used') : `${K.soft(`seal #${r.height.toLocaleString('en-US')} · ${r.ms} ms · code ${r.commit ?? '?'}`)}${r.behind ? K.red(` · ${r.behind} behind`) : ''}`;
        out(`  ${r.netOk ? K.green('●') : K.red('●')} ${pad(r.n, 40)} ${st}${cfg.nodes.includes(r.n) ? '' : K.soft('  · spare')}`);
      }
      out(K.soft(`  ${s.expected ? `network ${s.expected.slice(0, 16)}…${s.expected === MAINNET ? ' (mainnet)' : ''} pinned` : 'no network pinned yet'} · spares are learned from the network; node forget clears them`));
      useGoodNodes();
      return;
    }
    default: if (await extra.run(cmd, rest, o)) return; throw new Error(`unknown command «${cmd}» — type help`);
  }
}

async function expert() {
  clear();
  out(`${K.acc('xchain')} ${K.soft('expert mode · Tab completes · help lists commands · exit returns')}`);
  const completer = (line) => {
    const p = words(line); const endsSpace = /\s$/.test(line);
    if (p.length <= 1 && !endsSpace) { const hits = CMDS.filter((c) => c.startsWith(p[0] ?? '')); return [hits.length ? hits : CMDS, p[0] ?? '']; }
    if (SUB[p[0]] && (p.length === 1 || (p.length === 2 && !endsSpace))) { const cur = endsSpace ? '' : p[1] ?? ''; const hits = SUB[p[0]].filter((c) => c.startsWith(cur)); return [hits, cur]; }
    return [[], line];
  };
  const rl = createInterface({ input: process.stdin, output: process.stdout, completer, terminal: true, historySize: 200 });
  const prompt = () => rl.setPrompt(`${K.acc('xchain')}${K.soft('›')} `) || rl.prompt();
  await new Promise((done) => {
    prompt();
    rl.on('line', async (line) => {
      if (line.trim() === 'exit' || line.trim() === 'quit') { rl.close(); return; }
      rl.pause();
      try { await run(line.trim()); } catch (e) { out(`  ${K.red('✗')} ${e.message}${e.detail && e.detail !== e.message ? K.soft(` (${e.detail})`) : ''}`); }
      rl.resume(); prompt();
    });
    rl.on('close', done);
  });
}

// ───────────── the command center (the default full-screen view) ─────────────
let whoCache = null;
async function center() {
  setRaw(false);
  whoCache = (await chain.account(acct.address).catch(() => null))?.nick ?? null;
  return commandCenter({
    version: VERSION, home: HOME, histFile: join(HOME, 'history'),
    walletName: process.env.XCHAIN_WORDS ? 'from words' : cfg.current ?? '',
    who: () => (whoCache ? '@' + whoCache : shortA(acct.address)),
    nodes: () => allNodes(), commands: CMDS,
    run: (line) => run(line),
    setSink: (s) => { sink = s; },
    complete: (line) => {
      const p = words(line); const endsSpace = /\s$/.test(line);
      const all = [...CMDS, 'clear', 'menu'];
      if (p.length <= 1 && !endsSpace) return [all.filter((c) => c.startsWith(p[0] ?? '')), p[0] ?? ''];
      if (SUB[p[0]] && (p.length === 1 || (p.length === 2 && !endsSpace))) { const cur = endsSpace ? '' : p[1] ?? ''; return [SUB[p[0]].filter((c) => c.startsWith(cur)), cur]; }
      return [[], ''];
    },
    classic: () => home({ back: true }),
  });
}

// ───────────── start ─────────────
async function unlockCurrent() {
  if (process.env.XCHAIN_WORDS) { acct = (await Account.fromWords(process.env.XCHAIN_WORDS)).account; return; }
  const w = cfg.wallets.find((x) => x.name === (process.env.XCHAIN_WALLET || cfg.current)) ?? cfg.wallets[0];
  if (!w) throw new Error('no wallet yet: run `xchain` once to create or restore one');
  const pw = process.env.XCHAIN_PASSWORD ?? (await ask(`password for ${w.name}:`, { hidden: true }));
  acct = await Account.unlock(JSON.parse(readFileSync(walletFile(w.name), 'utf8')), pw);
}

const argv = process.argv.slice(2);
// `xchain … | head` closes the pipe early: stop quietly instead of crashing
process.stdout.on('error', (e) => { if (e.code === 'EPIPE') process.exit(process.exitCode ?? 0); throw e; });
try {
  if (argv[0] === '--version' || argv[0] === 'version') { out(`xchain ${VERSION}`); process.exit(0); }
  if (argv[0] === 'verify') { await verifyCopy(argv[1], argv[2]); process.exit(0); }
  if (argv[0] === '--help' || argv[0] === '-h') { for (const [c, d] of HELP) out(c ? `  ${pad(c, 64)} ${d}` : `
  ${d}`); process.exit(0); }
  if (!argv.length || argv[0] === 'menu') {
    await startUp(); if (process.env.XCHAIN_WORDS) await unlockCurrent(); else await openWallet();
    if (argv[0] === 'menu' || !tty || process.env.XCHAIN_CLASSIC || (process.stdout.columns || 80) < 72 || (process.stdout.rows || 24) < 20) await home();
    else { await center(); acct = null; out(K.soft('  locked. bye.')); process.exit(0); }
  }
  else if (argv[0] === 'expert') { await trust.survey(); useGoodNodes(); await unlockCurrent(); setRaw(false); await expert(); process.exit(0); }
  else { const { o: f, rest: r } = opts(argv.slice(1)); oneShot = true; await trust.survey(); useGoodNodes(); if (!isReadOnly(argv[0], r, f) && !['doctor', 'check', 'node', 'info', 'receipts'].includes(argv[0]) && !(argv[0] === 'audit' && r[0])) await unlockCurrent(); setRaw(false); await run(argv.map((a) => (/\s/.test(a) ? `"${a}"` : a)).join(' ')); process.exitCode = 0; }
} catch (e) { setRaw(false); out(`  ${K.red('✗')} ${e.message}${e.detail ? K.soft(` (${e.detail})`) : ''}`); process.exitCode = 1; setTimeout(() => process.exit(1), 150); } // let sockets close first (Windows)
