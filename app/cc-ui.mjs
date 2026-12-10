// xchain command center · the full-screen terminal workstation (rendering + input only; data comes from cc-sys / cc-net,
// commands from the wallet's own run()). Monochrome. Left: this machine. Centre: the real xchain terminal.
// Right: the network. Bottom: keys and status. Redraws only the rows that changed.
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { emitKeypressEvents } from 'node:readline';
import { createSysMon } from './cc-sys.mjs';
import { createNetMon, derive } from './cc-net.mjs';
import { LOGO_ART } from './cc-intro.mjs';

// ───────────── palette (truecolour) ─────────────
const rgb = (h) => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16)).join(';');
const P = { bg0: '#050505', bg: '#080808', panel: '#0D0D0D', t1: '#FFFFFF', t2: '#A0A0A0', t3: '#666666', br: '#303030', hi: '#D0D0D0', faint: '#1A1A1A', ok: '#7FAF86', bad: '#B5483F', black: '#050505' };
const ST = (fg, bg = P.bg, bold = false) => `38;2;${rgb(fg)};48;2;${rgb(bg)}${bold ? ';1' : ''}`;
const S = {
  t1: ST(P.t1), t1b: ST(P.t1, P.bg, true), t2: ST(P.t2), t3: ST(P.t3), br: ST(P.br), faint: ST(P.faint), hi: ST(P.hi),
  ok: ST(P.ok), bad: ST(P.bad), okb: ST(P.ok, P.bg, true), inv: ST(P.black, P.hi, true), invDim: ST(P.t1, '#262626', true),
  p1: ST(P.t1, P.panel), p1b: ST(P.t1, P.panel, true), p2: ST(P.t2, P.panel), p3: ST(P.t3, P.panel), pbr: ST(P.br, P.panel), pok: ST(P.ok, P.panel), pbad: ST(P.bad, P.panel), pinv: ST(P.black, P.hi, true),
};

// ───────────── a grid of cells ─────────────
class Grid {
  constructor(w, h) { this.w = w; this.h = h; this.ch = new Array(w * h).fill(' '); this.st = new Array(w * h).fill(S.t1); }
  fill(x, y, w, h, st, ch = ' ') { for (let j = y; j < y + h; j++) for (let i = x; i < x + w; i++) this.set(i, j, ch, st); }
  set(x, y, c, st) { if (x < 0 || y < 0 || x >= this.w || y >= this.h || (this.clip && (x < this.clip[0] || x >= this.clip[1]))) return; const k = y * this.w + x; this.ch[k] = c; if (st) this.st[k] = st; }
  put(x, y, s, st, max = Infinity) { let i = 0; for (const c of String(s)) { if (i >= max) break; this.set(x + i, y, c, st); i++; } return i; }
  // segments: [[text, style], …]
  segs(x, y, segs, max = Infinity) { let i = 0; for (const [t, st] of segs) { const n = this.put(x + i, y, t, st, max - i); i += n; if (i >= max) break; } return i; }
  row(y) {
    let out = '', cur = null;
    for (let x = 0; x < this.w; x++) { const k = y * this.w + x; if (this.st[k] !== cur) { cur = this.st[k]; out += `\x1b[0;${cur}m`; } out += this.ch[k]; }
    return out + '\x1b[0m';
  }
}

// ───────────── helpers ─────────────
const vis = (s) => [...String(s)].length;
const cut = (s, n) => (n <= 0 ? '' : vis(s) > n ? [...String(s)].slice(0, Math.max(0, n - 1)).join('') + '…' : String(s));
const padR = (s, n) => cut(s, n) + ' '.repeat(Math.max(0, n - vis(cut(s, n))));
const padL = (s, n) => ' '.repeat(Math.max(0, n - vis(cut(s, n)))) + cut(s, n);
const n0 = (v) => Number(v).toLocaleString('en-US');
const bytes = (b) => (b == null ? 'n/a' : b >= 1e12 ? `${(b / 1e12).toFixed(1)} TB` : b >= 1e9 ? `${(b / 1e9).toFixed(1)} GB` : b >= 1e6 ? `${(b / 1e6).toFixed(1)} MB` : b >= 1e3 ? `${(b / 1e3).toFixed(0)} KB` : `${b} B`);
const dur = (ms) => { const s = Math.max(0, Math.floor(ms / 1000)); const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60); return d ? `${d}d ${h}h` : h ? `${h}h ${String(m).padStart(2, '0')}m` : m ? `${m}m ${String(s % 60).padStart(2, '0')}s` : `${s % 60}s`; };
const short = (ms) => { const s = Math.max(0, ms / 1000); return s < 60 ? `${Math.round(s)}s` : s < 3600 ? `${Math.round(s / 60)}m` : s < 86400 ? `${Math.round(s / 3600)}h` : `${Math.round(s / 86400)}d`; };
const ago = (t) => (t ? `${dur(Date.now() - t)} ago` : '—');
const xpc = (u) => (u == null ? '—' : (u / 1000).toLocaleString('en-US', { minimumFractionDigits: 3, maximumFractionDigits: 3 }));
const pct = (v) => `${Math.round(v * 100)}%`;
// Text from the network can hold emoji or wide characters: map the node's log icons, drop anything not one cell wide.
const ICON = { '🔏': '■', '🗳': '◆', '📜': '›', '🎁': '+', '✅': '✓', '❌': '✗', '⚠': '!', '🔁': '↻', '🔗': '⇄', '📥': '↓', '📤': '↑', '🌱': '·', '⏳': '…', '🚫': '✗', '💤': '·', '🆕': '+' };
const clean = (s) => [...String(s ?? '')].map((c) => {
  if (ICON[c]) return ICON[c];
  const p = c.codePointAt(0);
  if (p < 32 || p === 0x7f || p > 0xffff || p === 0xfe0f || p === 0x200d) return '';
  if ((p >= 0x1100 && p <= 0x115f) || (p >= 0x2600 && p <= 0x27bf) || (p >= 0x2b00 && p <= 0x2bff) || (p >= 0x2e80 && p <= 0xa4cf) || (p >= 0xac00 && p <= 0xd7a3) || (p >= 0xf900 && p <= 0xfaff) || (p >= 0xfe30 && p <= 0xfe4f) || (p >= 0xff00 && p <= 0xff60) || (p >= 0xffe0 && p <= 0xffe6)) return '';
  return c;
}).join('').replace(/\s+/g, ' ').trim();

// Braille area graph: w cells = 2w samples, h rows = 4h levels.
function braille(values, w, h, max) {
  const n = w * 2, v = values.slice(-n); while (v.length < n) v.unshift(null);
  const top = max ?? Math.max(1e-9, ...v.filter((x) => x != null));
  const lv = v.map((x) => (x == null ? 0 : Math.max(x > 0 ? 1 : 0, Math.round((x / top) * h * 4))));
  const L = [0x40, 0x4, 0x2, 0x1], R = [0x80, 0x20, 0x10, 0x8];
  const rows = [];
  for (let r = 0; r < h; r++) {
    let line = '';
    for (let c = 0; c < w; c++) {
      let b = 0; const base = (h - 1 - r) * 4;
      for (let k = 0; k < 4; k++) { if (lv[c * 2] > base + k) b |= L[k]; if (lv[c * 2 + 1] > base + k) b |= R[k]; }
      line += String.fromCharCode(0x2800 + b);
    }
    rows.push(line);
  }
  return rows;
}
const bar = (part, n, on = '█', off = '░') => { const k = Math.max(0, Math.min(n, Math.round(part * n))); return [on.repeat(k), off.repeat(n - k)]; };
// a 3×5 pixel font for the clock, drawn with half blocks into 3 text rows
const DIG = { 0: ['###', '#.#', '#.#', '#.#', '###'], 1: ['.#.', '##.', '.#.', '.#.', '###'], 2: ['###', '..#', '###', '#..', '###'], 3: ['###', '..#', '.##', '..#', '###'], 4: ['#.#', '#.#', '###', '..#', '..#'], 5: ['###', '#..', '###', '..#', '###'], 6: ['###', '#..', '###', '#.#', '###'], 7: ['###', '..#', '.#.', '.#.', '.#.'], 8: ['###', '#.#', '###', '#.#', '###'], 9: ['###', '#.#', '###', '..#', '###'], ':': ['.', '#', '.', '#', '.'] };
function bigText(s) {
  const px = [0, 1, 2, 3, 4, 5].map((r) => [...s].map((c) => (DIG[c]?.[r] ?? '.'.repeat((DIG[c]?.[0] ?? '...').length))).join('.'));
  return [0, 2, 4].map((r) => [...px[r]].map((_, i) => { const a = px[r][i] === '#', b = px[r + 1]?.[i] === '#'; return a && b ? '█' : a ? '▀' : b ? '▄' : ' '; }).join(''));
}
// ANSI from the wallet's own output → segments in this palette
function ansiSegs(line) {
  const segs = []; let st = S.t1, inv = false;
  const parts = String(line).split(/\x1b\[([0-9;]*)m/);
  for (let i = 0; i < parts.length; i++) {
    if (i % 2 === 0) { if (parts[i]) segs.push([clean2(parts[i]), inv ? S.inv : st]); continue; }
    const c = parts[i];
    if (c === '' || c === '0') { st = S.t1; inv = false; continue; }
    if (c === '7' || c.startsWith('48;5;231')) { inv = true; continue; }
    if (c.startsWith('48;5;238')) { inv = false; st = S.invDim; continue; }
    const m = /38;5;(\d+)/.exec(c);
    if (m) { const g = Number(m[1]); st = g === 231 || g >= 250 ? (c.includes('1;') || c.startsWith('1') ? S.t1b : S.t1) : g >= 243 ? S.t2 : S.t3; continue; }
    if (c === '1') st = S.t1b; else if (c === '2') st = S.t3;
  }
  return segs;
}
const clean2 = (s) => [...s].filter((c) => { const p = c.codePointAt(0); return p >= 32 && p !== 0x7f && p <= 0xffff && p !== 0xfe0f; }).join('');
// wrap segments to width w
function wrapSegs(segs, w) {
  const lines = [[]]; let len = 0;
  for (const [t, st] of segs) {
    for (const c of t) { if (len >= w) { lines.push([]); len = 0; } const L = lines.at(-1); if (L.length && L.at(-1)[1] === st) L.at(-1)[0] += c; else L.push([c, st]); len++; }
  }
  return lines;
}

// a section header in the eDEX manner: a small caps title, a thin rule, a tag on the right
const head = (g, x, y, w, title, tag = '', tagSt = S.t3) => {
  g.put(x, y, '▌', S.hi); g.put(x + 2, y, title, S.t1b);
  const tw = vis(tag); g.put(x + 3 + vis(title), y, '─'.repeat(Math.max(0, w - vis(title) - tw - 5)), S.br);
  if (tag) g.put(x + w - tw, y, tag, tagSt);
};
// ───────────── the command center ─────────────
export async function commandCenter(ctx) {
  const out = process.stdout, inp = process.stdin;
  const sys = createSysMon({ home: ctx.home });
  const net = createNetMon({ nodes: ctx.nodes });
  const histFile = ctx.histFile;
  let hist = []; try { hist = readFileSync(histFile, 'utf8').split('\n').filter(Boolean).slice(-500); } catch { /* first run */ }
  const term = { lines: [], scroll: 0, input: '', cur: 0, hi: null, busy: null, spin: '', blink: true, saved: '' };
  let focus = 'term', zoom = false, page = 0, logScroll = 0, quitArm = 0, prev = [], W = 0, H = 0, dirty = true, alive = true, flash = null;
  const t0 = Date.now();

  const say = (segs) => { term.lines.push(Array.isArray(segs) ? segs : ansiSegs(segs)); if (term.lines.length > 2000) term.lines.splice(0, term.lines.length - 2000); if (term.scroll) term.scroll++; dirty = true; };
  const banner = () => {
    for (const l of LOGO_ART) say([['  ', S.t1], ...l.match(/█+|[^█]+/g).map((p) => [p, p[0] === '█' ? S.t1b : S.t3])]);
    say([['']]);
    say([['  XCHAIN COMMAND CENTER ', S.t1b], [`v${ctx.version}`, S.t3], ['  ·  ML-DSA-87 + Ed25519', S.t3]]);
    say([['  wallet ', S.t3], [ctx.walletName ?? '—', S.t1], ['   ', S.t3], [ctx.who(), S.t1b], ['   keys stay on this computer', S.t3]]);
    say([['  type ', S.t3], ['help', S.t1], [' for commands · ', S.t3], ['Tab', S.t1], [' completes · ', S.t3], ['↑↓', S.t1], [' history · ', S.t3], ['F6', S.t1], [' classic menu', S.t3]]);
    say([['']]);
  };
  banner();

  const prompt = () => [[`xchain://`, S.t3], [ctx.who(), S.t1b], [' › ', S.t2]];
  const exec = async (line, { echo = true } = {}) => {
    const l = line.trim();
    if (echo) say([...prompt(), [line, S.t1]]);
    if (!l) return;
    if (hist.at(-1) !== l) { hist.push(l); try { mkdirSync(dirname(histFile), { recursive: true }); writeFileSync(histFile, hist.slice(-500).join('\n') + '\n'); } catch { /* read-only home */ } }
    if (l === 'clear' || l === 'cls') { term.lines = []; term.scroll = 0; return; }
    if (l === 'exit' || l === 'quit' || l === 'lock') { quit(); return; }
    if (l === 'menu') { await classic(); return; }
    if (l === 'banner') { banner(); return; }
    term.busy = l; term.spin = ''; dirty = true;
    const started = Date.now();
    try { await ctx.run(l); }
    catch (e) { say([['  ✗ ', S.bad], [String(e.message), S.t1], ...(e.detail && e.detail !== e.message ? [[` (${e.detail})`, S.t3]] : [])]); }
    finally { term.busy = null; term.spin = ''; dirty = true; if (Date.now() - started > 1500) say([[`  · ${((Date.now() - started) / 1000).toFixed(1)} s`, S.t3]]); }
    if (/^(send|undo|nick|split|token)\b/.test(l)) net.refresh();
  };

  // ───── layout + drawing ─────
  const draw = () => {
    // Windows Terminal (ConPTY) does not always send a resize event: ask the console for its real size on every frame
    let cw = out.columns || 100, ch = out.rows || 30;
    try { const sz = out.getWindowSize?.(); if (sz?.[0] > 0 && sz?.[1] > 0) { [cw, ch] = sz; out.columns = cw; out.rows = ch; } } catch { /* not a tty */ }
    if ((W && cw !== W) || (H && ch !== H)) { prev = []; out.write('[0m[2J'); }
    W = cw; H = ch;
    const g = new Grid(W, H); g.fill(0, 0, W, H, S.t1);
    const ss = sys.snap(), ns = net.snap(), d = derive(ns);
    const compact = W < 110 || H < 26;
    // top bar
    g.fill(0, 0, W, 1, S.t1);
    let x = g.segs(0, 0, [[' XCHAIN ', S.inv], [' COMMAND CENTER', S.t2], [`  v${ctx.version}`, S.t3]]);
    const now = new Date(), clock = now.toTimeString().slice(0, 8), date = now.toISOString().slice(0, 10);
    const right = [[date + ' ', S.t3], [clock + ' ', S.t1b]];
    const live = ns.online ? [['● ', S.ok], ['LIVE', S.t1b]] : [['○ ', S.bad], [ns.polls ? 'OFFLINE' : 'CONNECTING', S.t1b]];
    const mid = [...live, ['  ', S.t3], [ns.stats ? (ns.stats.main ? 'MAINNET' : 'TESTNET') : '—', S.t1], ['  ·  SEAL ', S.t3], [ns.stats ? '#' + n0(ns.stats.height) : '—', S.t1], ['  ·  ', S.t3], [d.synced == null ? '—' : d.synced ? 'IN SYNC' : 'CATCHING UP', d.synced === false ? S.bad : S.t2]];
    const midW = mid.reduce((n, [t]) => n + vis(t), 0);
    if (W - x - 22 > midW + 4) g.segs(Math.max(x + 2, Math.floor((W - midW) / 2)), 0, mid);
    g.segs(W - 21, 0, right);
    g.put(0, 1, '─'.repeat(W), S.faint);
    // bottom: keys + status
    const keysY = H - 2, statY = H - 1;
    g.put(0, keysY - 1, '─'.repeat(W), S.faint);
    const KEYS = [['F1', 'HELP'], ['F2', 'BALANCE'], ['F3', 'HISTORY'], ['F4', 'NETWORK'], ['F5', 'REFRESH'], ['F6', 'MENU'], ['F7', 'LOG'], ['F8', compact ? 'PANEL' : zoom ? 'PANELS' : 'ZOOM'], ['F10', 'EXIT']];
    let kx = 1;
    for (const [k, l] of KEYS) { if (kx + k.length + l.length + 4 > W - 1) break; kx += g.segs(kx, keysY, [[` ${k} `, S.invDim], [` ${l}`, S.t2]]) + 2; }
    const mod = focus === 'log' ? 'NODE LOG' : compact && page ? ['', 'SYSTEM', 'NETWORK'][page] : 'TERMINAL';
    const stL = [[' ', S.t3], [mod, S.t1b], ['  ·  ', S.t3], [ctx.walletName ?? '', S.t2], ['  ·  ', S.t3], [ns.node ? ns.node.replace(/^https?:\/\//, '') : 'no node', S.t2], [ns.latency != null ? `  ${Math.round(ns.latency)} ms` : '', S.t3]];
    const hint = flash && Date.now() < flash.until ? [[flash.text + ' ', flash.st ?? S.t1]] : focus === 'log' ? [['↑↓ scroll  ·  Esc back ', S.t3]] : [['Tab complete  ·  ↑↓ history  ·  PgUp/PgDn scroll  ·  Ctrl+C interrupt ', S.t3]];
    g.segs(0, statY, stL, W);
    const hw = hint.reduce((n, [t]) => n + vis(t), 0); const sl = stL.reduce((n, [t]) => n + vis(t), 0);
    if (W - sl - 2 > hw) g.segs(W - hw, statY, hint);

    const top = 2, bot = keysY - 2, bh = bot - top + 1;
    if (compact) {
      g.clip = [1, W - 1];
      if (page === 1) drawSystem(g, 1, top, W - 2, bh, ss, true);
      else if (page === 2) drawNetwork(g, 1, top, W - 2, bh, ns, d, true);
      else drawTerm(g, 0, top, W, bh);
      g.clip = null;
    } else if (zoom) drawTerm(g, 0, top, W, bh);
    else {
      const L = Math.max(28, Math.min(38, Math.round(W * 0.2))), R = Math.max(34, Math.min(46, Math.round(W * 0.24)));
      g.clip = [1, 1 + L]; drawSystem(g, 1, top, L, bh, ss, false);
      g.clip = [W - R - 1, W - 1]; drawNetwork(g, W - R - 1, top, R, bh, ns, d, false);
      g.clip = null; drawTerm(g, L + 2, top, W - L - R - 4, bh);
      for (let y = top; y <= bot; y++) { g.set(L + 1, y, ' ', S.t1); g.set(W - R - 2, y, ' ', S.t1); }
    }
    // paint
    const rows = []; for (let y = 0; y < H; y++) rows.push(g.row(y));
    let buf = '\x1b[?25l';
    for (let y = 0; y < H; y++) if (rows[y] !== prev[y]) buf += `\x1b[${y + 1};1H${rows[y]}`;
    if (buf.length > 6) out.write(buf);
    prev = rows; dirty = false;
  };

  // a section header in the eDEX manner: a small caps title, a thin rule, a tag on the right

  const kv = (g, x, y, w, k, v, vst = S.t1, kw = 9) => { g.put(x, y, padR(k, kw), S.t3); g.put(x + kw, y, cut(v, w - kw), vst); };

  function drawSystem(g, x, y, w, h, s, wide) {
    const end = y + h; let r = y;
    const sec = (need) => r + need <= end;
    // clock
    if (sec(6)) {
      const t = new Date(); const hhmm = t.toTimeString().slice(0, 5);
      head(g, x, r++, w, 'SYSTEM', s.host ? cut(s.host, Math.max(6, w - 12)) : '');
      const big = bigText(hhmm);
      big.forEach((l, i) => g.put(x + 1, r + i, l, S.t1b));
      const bx = x + 1 + vis(big[0]) + 1, day = t.toLocaleDateString('en-US', { weekday: 'short' }).toUpperCase(), date = `${t.getFullYear()}-${String(t.getMonth() + 1).padStart(2, '0')}-${String(t.getDate()).padStart(2, '0')}`;
      g.put(bx, r + 2, String(t.getSeconds()).padStart(2, '0'), S.t2);
      if (x + w - (bx + 3) >= 10) { g.put(bx + 4, r, day, S.t3); g.put(bx + 4, r + 1, date, S.t2); r += 4; }
      else { r += 4; kv(g, x, r++, w, 'DATE', `${day} ${date}`, S.t2); }
      kv(g, x, r++, w, 'OS', `${s.os} ${s.arch}`, S.t2);
      if (sec(1)) kv(g, x, r++, w, 'UPTIME', dur(Date.now() - s.started), S.t1);
      if (sec(1)) kv(g, x, r++, w, 'RUNTIME', `node ${s.node}`, S.t2);
      r++;
    }
    if (sec(5)) {
      head(g, x, r++, w, 'CPU', `${s.cores} cores`);
      g.put(x, r, padR(s.model || '—', w - 6), S.t3); g.put(x + w - 4, r++, padL(pct(s.cpu), 4), S.t1b);
      const gh = h >= 34 ? 3 : 2;
      if (sec(gh)) { braille(s.cpuHist, w, gh, 1).forEach((l, i) => g.put(x, r + i, l, S.hi)); r += gh; }
      const cols = 2, cw = Math.floor((w - 1) / cols), max = Math.min(s.perCore.length, wide ? 16 : h >= 40 ? 12 : 8);
      for (let i = 0; i < max && sec(1); i += cols) {
        for (let c = 0; c < cols && i + c < max; c++) {
          const v = s.perCore[i + c], bw = cw - 9, [on, off] = bar(v, bw, '▮', '▯');
          g.segs(x + c * (cw + 1), r, [[padL(String(i + c + 1), 2) + ' ', S.t3], [on, v > 0.85 ? S.bad : S.hi], [off, S.br], [padL(pct(v), 5), S.t2]]);
        }
        r++;
      }
      if (sec(1)) kv(g, x, r++, w, 'TEMP', s.temp != null ? `${s.temp.toFixed(0)} °C` : 'n/a on this OS', s.temp != null ? S.t1 : S.t3);
      if (s.load && sec(1)) kv(g, x, r++, w, 'LOAD', s.load.map((v) => v.toFixed(2)).join('  '), S.t2);
      r++;
    }
    if (sec(4)) {
      const used = s.mem.total - s.mem.free, p = used / s.mem.total;
      head(g, x, r++, w, 'MEMORY', bytes(s.mem.total));
      // a dot field: every cell is 1/N of the RAM
      const rows2 = h >= 36 ? 2 : 1, cells = w * rows2, k = Math.round(p * cells);
      for (let j = 0; j < rows2; j++) for (let i = 0; i < w; i++) { const n = j * w + i; g.set(x + i, r + j, n < k ? '▪' : '·', n < k ? S.hi : S.br); }
      r += rows2;
      if (sec(1) && w >= 34) g.segs(x, r++, [['USED ', S.t3], [bytes(used), S.t1], [`  ${pct(p)}`, S.t2], ['   FREE ', S.t3], [bytes(s.mem.free), S.t2]]);
      else if (sec(2)) { g.segs(x, r++, [[padR('USED', 9), S.t3], [bytes(used), S.t1], [`  ${pct(p)}`, S.t2]]); kv(g, x, r++, w, 'FREE', bytes(s.mem.free), S.t2); }
      r++;
    }
    if (s.disk && sec(4)) {
      const used = s.disk.total - s.disk.free, p = used / s.disk.total;
      head(g, x, r++, w, 'STORAGE', cut(s.disk.path.replace(/\\/g, '/').replace(/^.*\/(\.?[^/]+)$/, '…/$1'), 16));
      const [on, off] = bar(p, w - 6, '━', '─'); g.segs(x, r++, [[on, S.hi], [off, S.br], [padL(pct(p), 6), S.t1b]]);
      if (sec(1)) g.segs(x, r++, [[padR('USED', 9), S.t3], [bytes(used), S.t1], [' / ', S.t3], [bytes(s.disk.total), S.t2]]);
      if (sec(1)) kv(g, x, r++, w, 'FREE', bytes(s.disk.free), S.t2);
      if (sec(1)) kv(g, x, r++, w, 'WALLET', s.dataBytes != null ? `${bytes(s.dataBytes)} · ${s.dataFiles} files` : 'n/a', S.t2);
      r++;
    }
    if (sec(3)) {
      head(g, x, r++, w, 'PROCESS', `pid ${s.proc.pid}`);
      g.segs(x, r++, [['xchain ', S.t1], ['wallet', S.t3], [padL(`cpu ${(s.proc.cpu * 100).toFixed(1)}%`, w - 13), S.t2]]);
      if (sec(1)) g.segs(x, r++, [['rss ', S.t3], [bytes(s.proc.rss), S.t2], ['  heap ', S.t3], [bytes(s.proc.heap), S.t2]]);
    }
  }

  function drawNetwork(g, x, y, w, h, ns, d, wide) {
    if (focus === 'log') return drawLog(g, x, y, w, h, ns);
    const end = y + h; let r = y; const sec = (need) => r + need <= end;
    const st = ns.stats;
    // NETWORK
    head(g, x, r++, w, 'NETWORK', ns.online ? '● LIVE' : ns.polls ? '○ OFFLINE' : '○ …', ns.online ? S.ok : S.bad);
    if (!st) { g.put(x, r++, cut(ns.error ? `no node answered: ${ns.error}` : 'connecting…', w), S.t3); r++; }
    else {
      kv(g, x, r++, w, 'CHAIN', `${st.main ? 'mainnet' : 'testnet'} · ${st.ticker ?? 'XPC'}`, S.t1);
      if (sec(1)) kv(g, x, r++, w, 'NET ID', `${st.net.slice(0, 10)}…${st.net.slice(-6)}`, S.t2);
      if (sec(1)) g.segs(x, r++, [[padR('SEAL', 9), S.t3], ['#' + n0(st.height), S.t1b], [`  ${ago(st.lastSeal?.time)}`, S.t2]]);
      if (sec(1) && st.heartbeatMs) {
        const p = Math.min(1, (Date.now() - (st.lastSeal?.time ?? Date.now())) / st.heartbeatMs), [on, off] = bar(p, w - 15, '━', '─');
        g.segs(x, r++, [[padR('NEXT', 9), S.t3], [on, S.hi], [off, S.br], [padL(`≤${Math.round(st.heartbeatMs / 1000)}s`, 6), S.t3]]);
      }
      if (sec(1) && d.epoch != null) kv(g, x, r++, w, 'EPOCH', `${d.epoch}${d.epochLeftMs != null ? ` · next in ${dur(d.epochLeftMs - (Date.now() - ns.lastOk))}` : ''}`, S.t2);
      if (sec(1)) kv(g, x, r++, w, 'SUPPLY', `${xpc(st.circulating)} XPC`, S.t2);
      if (sec(1)) kv(g, x, r++, w, 'ACCOUNTS', `${n0(st.holders)} holders · ${n0(st.nicks)} nicks`, S.t2);
      if (sec(1)) kv(g, x, r++, w, 'PENDING', d.pending != null ? `${d.pending} waiting at the node` : 'n/a', S.t2);
      r++;
    }
    // VALIDATORS
    if (d.set.length && sec(3)) {
      head(g, x, r++, w, 'VALIDATORS', `${d.set.length} active${d.jailed ? ` · ${d.jailed} jailed` : ''}`);
      const nw = Math.max(8, w - 25);
      for (const v of d.set.slice(0, wide ? 21 : 7)) {
        if (!sec(1)) break;
        const p = d.total ? v.weight / d.total : 0, [on, off] = bar(p, 6, '━', '─'), me = v.name === d.proposer;
        g.segs(x, r++, [[me ? '▸ ' : '  ', S.t1b], [padR(clean(v.name), nw), me ? S.t1b : S.t2], [padL(`${(p * 100).toFixed(1)}%`, 6), S.t1], [' ', S.t1], [on, S.hi], [off, S.br], [padL(v.turns != null ? `${v.turns}/${v.misses}` : '', 7), v.misses ? S.bad : S.t3]]);
      }
      if (sec(1) && d.quorum && d.total) g.segs(x, r++, [['  quorum ', S.t3], [`${((d.quorum / d.total) * 100).toFixed(1)}%`, S.t2], ['  ·  turns/missed', S.t3]]);
      r++;
    }
    // P2P
    if (ns.status && sec(3)) {
      const inn = d.peers.filter((p) => !p.outbound).length;
      head(g, x, r++, w, 'P2P', `via ${clean(ns.status.id ?? 'node')}`);
      g.segs(x, r++, [[padR('PEERS', 9), S.t3], [String(d.peers.length), S.t1b], [`  in ${inn} · out ${d.peers.length - inn}`, S.t2]]);
      for (const p of d.peers.slice(0, wide ? 12 : 4)) { if (!sec(1)) break; g.segs(x, r++, [[p.outbound ? ' → ' : ' ← ', S.t3], [padR(clean(p.validator ?? p.key), w - 22), S.t2], [padL(p.key.slice(0, 8), 9), S.t3], [p.outbound ? ' out' : '  in', S.t3]]); }
      r++;
    }
    // ACTIVITY
    if (d.seals.length && sec(5)) {
      head(g, x, r++, w, 'ACTIVITY', `${d.sealsSeen} seals seen`);
      const gh = h >= 40 ? 3 : 2;
      const top = Math.max(0, ...d.seals.map((s) => s.xs ?? 0));
      if (top > 0) braille(d.seals.map((s) => s.xs ?? 0), w, gh, top).forEach((l, i) => g.put(x, r + i, l, S.hi));
      else { g.put(x, r + gh - 1, '⣀'.repeat(w), S.br); g.put(x, r + gh - 2, cut('no transfers in the seals seen · heartbeats only', w), S.t3); }
      r += gh;
      g.segs(x, r++, [['tx per seal', S.t3], [padL(`${d.xsSeen} tx · ${d.xsPerMin != null ? d.xsPerMin.toFixed(2) : '—'}/min`, w - 11), S.t2]]);
      for (const it of ns.recent.slice(0, wide ? 10 : 3)) {
        if (!sec(1)) break;
        const who = it.toNick ? '@' + it.toNick : it.to ? it.to.slice(0, 9) + '…' : '';
        g.segs(x, r++, [[padR(clean(it.kind ?? 'tx'), 8), S.t3], [padL(xpc(it.amount), 12), S.t1], [' ', S.t1], [padR(clean(who), w - 25), S.t2], [padL(short(Date.now() - it.time), 4), S.t3]]);
      }
      r++;
    }
    // NODE LOG (fills what is left; F7 gives it the whole column and scrolls it)
    if (sec(3)) drawLog(g, x, r, w, end - r, ns);
  }
  function drawLog(g, x, y, w, h, ns) {
    let r = y;
    head(g, x, r++, w, 'NODE LOG', focus === 'log' ? 'SCROLL ↑↓ · ESC' : `${ns.events.length} events`, focus === 'log' ? S.t1b : S.t3);
    const lines = [];
    for (const e of ns.events) { const t = new Date(e.t).toTimeString().slice(0, 8); for (const l of wrapSegs([[t + ' ', S.t3], [clean(e.msg), S.t2]], w)) lines.push(l); }
    if (!lines.length) lines.push([[ns.online ? 'the node has not logged anything yet' : 'no node answered', S.t3]]);
    const room = y + h - r; const maxS = Math.max(0, lines.length - room); logScroll = Math.min(logScroll, maxS);
    for (const l of lines.slice(Math.max(0, lines.length - room - logScroll), lines.length - logScroll)) g.segs(x, r++, l, w);
  }

  function drawTerm(g, x, y, w, h) {
    // frame: corner brackets + faint rules
    const F = S.br, x2 = x + w - 1, y2 = y + h - 1;
    g.put(x, y, '┌' + '─'.repeat(w - 2) + '┐', S.faint); g.put(x, y2, '└' + '─'.repeat(w - 2) + '┘', S.faint);
    for (let j = y + 1; j < y2; j++) { g.set(x, j, '│', S.faint); g.set(x2, j, '│', S.faint); }
    for (const [cx, cy, a] of [[x, y, '┌─'], [x2 - 1, y, '─┐'], [x, y2, '└─'], [x2 - 1, y2, '─┘']]) g.put(cx, cy, a, S.hi);
    const ns = net.snap();
    const tag = `${ns.stats ? (ns.stats.main ? 'main' : 'test') : '—'} · ${ns.online ? 'online' : 'offline'} `;
    const room2 = w - vis(tag) - 9; // the title never runs into the tag
    const title = [[' TERMINAL ', S.inv], ['  xchain://', S.t3], [ctx.who(), S.t1b], [' ', S.t3]];
    g.segs(x + 3, y, title, Math.max(10, room2));
    if (room2 >= 22) g.put(x2 - vis(tag) - 3, y, ' ' + tag, ns.online ? S.t2 : S.bad);
    const ix = x + 2, iw = w - 4, top = y + 1, bot = y2 - 1, room = bot - top + 1;
    // all lines wrapped
    const lines = [];
    for (const l of term.lines) for (const s of wrapSegs(l.length ? l : [['', S.t1]], iw)) lines.push(s);
    // the live line: spinner while busy, else the prompt
    const live = [];
    if (term.busy) {
      const sp = '⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏'[Math.floor(Date.now() / 90) % 10];
      live.push(...wrapSegs([[` ${sp} `, S.t1b], [strip(term.spin) || term.busy, S.t2]], iw));
    } else {
      const pr = prompt(), pw = pr.reduce((n, [t]) => n + vis(t), 0);
      const before = term.input.slice(0, term.cur), at = term.input[term.cur] ?? ' ', after = term.input.slice(term.cur + 1);
      const segs = [...pr, [before, S.t1], [at, term.blink && focus === 'term' ? S.inv : S.t1], [after, S.t1]];
      const hint = !term.input && term.lines.length < 12 ? [['  type help', S.t3]] : [];
      live.push(...wrapSegs([...segs, ...hint], iw));
      void pw;
    }
    const all = [...lines, ...live];
    const maxS = Math.max(0, all.length - room); term.scroll = Math.min(term.scroll, maxS);
    const view = all.slice(Math.max(0, all.length - room - term.scroll), all.length - term.scroll);
    view.forEach((l, i) => g.segs(ix, top + i, l, iw));
    if (term.scroll) { const tag2 = ` ↑ ${term.scroll} lines · Esc to bottom `; g.put(x2 - vis(tag2) - 2, y2, tag2, S.inv); }
  }
  const strip = (s) => String(s).replace(/\x1b\[[0-9;]*m/g, '');

  // ───── input ─────
  const CMDS = ctx.commands;
  const complete = () => {
    const [hits, cur] = ctx.complete(term.input);
    if (!hits.length) return;
    if (hits.length === 1) { term.input = term.input.slice(0, term.input.length - cur.length) + hits[0] + ' '; term.cur = term.input.length; return; }
    let pre = hits[0]; for (const h2 of hits) while (!h2.startsWith(pre)) pre = pre.slice(0, -1);
    if (pre.length > cur.length) { term.input = term.input.slice(0, term.input.length - cur.length) + pre; term.cur = term.input.length; return; }
    say([...prompt(), [term.input, S.t1]]); say([['  ' + hits.join('   '), S.t2]]);
  };
  void CMDS;
  const fkey = (name) => {
    if (term.busy && ['f1', 'f2', 'f3', 'f4', 'f6'].includes(name)) { flash = { text: 'a command is running · Ctrl+C to detach', until: Date.now() + 2500, st: S.t1 }; return; }
    if (name === 'f1') exec('help');
    else if (name === 'f2') exec('balance');
    else if (name === 'f3') exec('history 12');
    else if (name === 'f4') exec('info');
    else if (name === 'f5') { net.refresh(); flash = { text: 'refreshing from the node…', until: Date.now() + 1500 }; }
    else if (name === 'f6') classic();
    else if (name === 'f7') { focus = focus === 'log' ? 'term' : 'log'; logScroll = 0; if (W < 110 || H < 26) page = focus === 'log' ? 2 : 0; if (focus === 'log') zoom = false; }
    else if (name === 'f8') { if (W < 110 || H < 26) page = (page + 1) % 3; else zoom = !zoom; }
    else if (name === 'f10') quit();
    dirty = true;
  };
  const onKey = (s, k = {}) => {
    if (!alive) return;
    const name = k.name;
    term.blink = true;
    if (k.ctrl && name === 'c') {
      if (term.busy) { say([['  ^C detached: the request keeps going at the node; its result will still print here', S.t3]]); term.busy = null; dirty = true; return; }
      if (term.input) { term.input = ''; term.cur = 0; dirty = true; return; }
      if (Date.now() - quitArm < 2000) return quit();
      quitArm = Date.now(); flash = { text: 'press Ctrl+C again (or F10) to lock and exit', until: Date.now() + 2000 }; dirty = true; return;
    }
    if (/^f\d+$/.test(name ?? '')) return fkey(name);
    if (name === 'pageup') { term.scroll += Math.max(1, (H - 8) >> 1); dirty = true; return; }
    if (name === 'pagedown') { term.scroll = Math.max(0, term.scroll - Math.max(1, (H - 8) >> 1)); dirty = true; return; }
    if (focus === 'log') {
      if (name === 'up') logScroll++; else if (name === 'down') logScroll = Math.max(0, logScroll - 1); else if (name === 'escape' || name === 'return') { focus = 'term'; logScroll = 0; if (W < 110 || H < 26) page = 0; }
      dirty = true; return;
    }
    if (name === 'escape') { term.scroll = 0; if (W < 110 || H < 26) page = 0; dirty = true; return; }
    if (k.ctrl && name === 'l') { term.lines = []; term.scroll = 0; dirty = true; return; }
    if (term.busy) return;
    if (name === 'return' || name === 'enter') { const l = term.input; term.input = ''; term.cur = 0; term.hi = null; term.scroll = 0; exec(l); dirty = true; return; }
    if (name === 'tab') { complete(); dirty = true; return; }
    if (name === 'up' || name === 'down') {
      if (!hist.length) return;
      if (term.hi === null) { term.saved = term.input; term.hi = hist.length; }
      term.hi = Math.max(0, Math.min(hist.length, term.hi + (name === 'up' ? -1 : 1)));
      term.input = term.hi === hist.length ? term.saved : hist[term.hi]; term.cur = term.input.length; dirty = true; return;
    }
    if (name === 'left') term.cur = Math.max(0, term.cur - 1);
    else if (name === 'right') term.cur = Math.min(term.input.length, term.cur + 1);
    else if (name === 'home' || (k.ctrl && name === 'a')) term.cur = 0;
    else if (name === 'end' || (k.ctrl && name === 'e')) term.cur = term.input.length;
    else if (name === 'backspace') { if (term.cur) { term.input = term.input.slice(0, term.cur - 1) + term.input.slice(term.cur); term.cur--; } }
    else if (name === 'delete') term.input = term.input.slice(0, term.cur) + term.input.slice(term.cur + 1);
    else if (k.ctrl && name === 'u') { term.input = term.input.slice(term.cur); term.cur = 0; }
    else if (k.ctrl && name === 'w') { const b = term.input.slice(0, term.cur).replace(/\S+\s*$/, ''); term.input = b + term.input.slice(term.cur); term.cur = b.length; }
    else if (s && !k.ctrl && !k.meta && [...s].every((c) => c >= ' ' && c !== '\x7f')) { term.input = term.input.slice(0, term.cur) + s + term.input.slice(term.cur); term.cur += s.length; }
    term.hi = null; dirty = true;
  };

  // ───── screen on / off ─────
  const enter = () => {
    out.write('\x1b[?1049h\x1b[?25l\x1b[2J'); prev = [];
    emitKeypressEvents(inp); if (inp.isTTY) inp.setRawMode(true); inp.resume(); inp.on('keypress', onKey);
  };
  const leave = () => {
    inp.off('keypress', onKey);
    out.write('\x1b[0m\x1b[2J\x1b[?25h\x1b[?1049l');
  };
  async function classic() {
    alive = false; leave(); ctx.setSink(null);
    try { await ctx.classic(); } catch (e) { process.stdout.write(`  ✗ ${e.message}\n`); }
    ctx.setSink(sinkObj); alive = true; enter(); dirty = true; draw();
  }
  const sinkObj = {
    width: () => Math.max(30, (zoom || W < 110 || H < 26 ? W : W - Math.max(28, Math.min(38, Math.round(W * 0.2))) - Math.max(34, Math.min(46, Math.round(W * 0.24))) - 4) - 4),
    line: (s) => { for (const l of String(s).split('\n')) say(l); },
    spin: (s) => { term.spin = s; dirty = true; },
  };
  ctx.setSink(sinkObj);
  let done;
  const finished = new Promise((r) => { done = r; });
  function quit() {
    if (!alive && !done) return;
    alive = false; clearInterval(iv); clearInterval(bl); sys.stop(); net.stop(); leave(); ctx.setSink(null);
    if (inp.isTTY) inp.setRawMode(false); inp.pause(); done();
  }

  sys.start(); net.start(); net.onUpdate(() => { dirty = true; });
  enter();
  const onResize = () => { prev = []; out.write('\x1b[2J'); dirty = true; draw(); };
  out.on('resize', onResize);
  // 1 s: clock + system graphs; the cursor blinks at 2 Hz; the spinner needs 10 Hz only while a command runs
  const iv = setInterval(() => { if (alive && (dirty || term.busy || Date.now() % 1000 < 110)) draw(); }, 100);
  const bl = setInterval(() => { term.blink = !term.blink; dirty = true; }, 530);
  draw();
  await finished;
  out.off('resize', onResize);
}

// ───────────── full-screen menu (the wallet picker and the classic home use it) ─────────────
// opts: { title, version, items: [{ icon, label, desc?, note?, value }], start, hotkeys: { key: value },
//         side: () => [segs…] (lines right of the logo), left: () => sections, right: () => sections,
//         keys: [[key, label]…], every: ms, tick: async () => {} }
// A section: { title, tag?, tagSt?, lines: [[[text, styleName], …], …] }. Style names: t1 t1b t2 t3 ok bad.
// Returns the chosen item's value, a hotkey's value, or null (Esc / q).
export async function menuScreen(o) {
  const out = process.stdout, inp = process.stdin;
  let sel = Math.max(0, Math.min(o.items.length - 1, o.start ?? 0)), prev = [], W = 0, H = 0, alive = true;
  const st = (n) => S[n] ?? S.t1;
  const draw = () => {
    let cw = out.columns || 100, ch = out.rows || 30;
    try { const sz = out.getWindowSize?.(); if (sz?.[0] > 0 && sz?.[1] > 0) [cw, ch] = sz; } catch { /* not a tty */ }
    if ((W && cw !== W) || (H && ch !== H)) { prev = []; out.write('\x1b[0m\x1b[2J'); }
    W = cw; H = ch;
    const g = new Grid(W, H); g.fill(0, 0, W, H, S.t1);
    // top bar
    g.segs(0, 0, [[' XCHAIN ', S.inv], [` ${o.title}`, S.t2], [o.version ? `  v${o.version}` : '', S.t3]]);
    const now = new Date();
    g.segs(W - 21, 0, [[now.toISOString().slice(0, 10) + ' ', S.t3], [now.toTimeString().slice(0, 8) + ' ', S.t1b]]);
    g.put(0, 1, '─'.repeat(W), S.faint);
    // logo + the lines beside it
    const keysY0 = H - 2, LS = o.left?.() ?? [], RS = o.right?.() ?? [];
    const showLogo = H >= 26 && W >= 64;
    const tall = (list) => list.reduce((n, x) => n + x.lines.length + 2, 0);
    const contentH = (showLogo ? 8 : 0) + 1 + Math.max(o.items.length, tall(LS), tall(RS));
    let y = 3 + Math.max(0, Math.floor((keysY0 - 5 - contentH) / 2.4)); // a little above the middle
    if (showLogo) {
      LOGO_ART.forEach((l, i) => { let x = 2; for (const p of l.match(/█+|[^█]+/g)) { g.put(x, y + i, p, p[0] === '█' ? S.t1b : S.t3); x += vis(p); } });
      const side = o.side?.() ?? [];
      side.forEach((segs, i) => { const w = segs.reduce((n, [t]) => n + vis(t), 0); if (i < 6 && W - 2 - w > 50) g.segs(W - 2 - w, y + i, segs.map(([t, s]) => [t, st(s)])); });
      y += 8;
    }
    const keysY = H - 2, statY = H - 1, bot = keysY - 2;
    g.put(0, keysY - 1, '─'.repeat(W), S.faint);
    // columns
    const wide = W >= 120, mid = W >= 92;
    const L = wide ? Math.max(30, Math.min(40, Math.round(W * 0.24))) : mid ? 30 : 0;
    const R = wide ? Math.max(32, Math.min(46, Math.round(W * 0.27))) : 0;
    const mx = L ? L + 3 : 1, mw = W - mx - (R ? R + 3 : 1);
    const sections = (list, x, w, y0) => {
      let r = y0;
      for (const s of list ?? []) {
        if (r + 2 > bot + 1) break;
        head(g, x, r++, w, s.title, s.tag ?? '', st(s.tagSt ?? 't3'));
        for (const l of s.lines) { if (r > bot) break; g.segs(x, r++, l.map(([t, n]) => [t, st(n)]), w); }
        r++;
      }
    };
    if (L) { g.clip = [1, 1 + L]; sections(LS, 1, L, y); }
    if (R) { g.clip = [W - R - 1, W - 1]; sections(RS, W - R - 1, R, y); }
    g.clip = [mx, mx + mw];
    // the menu
    head(g, mx, y, mw, o.menuTitle ?? 'MENU', `${sel + 1} / ${o.items.length}`);
    const lw = Math.min(mw - 12, Math.max(16, ...o.items.map((it) => vis(it.label))) + 2);
    const first = Math.max(0, Math.min(sel - Math.floor((bot - y - 1) / 2), o.items.length - (bot - y)));
    o.items.slice(first, first + (bot - y)).forEach((it, k) => {
      const j = first + k, r = y + 1 + k, on = j === sel;
      const n = j < 9 ? String(j + 1) : ' ';
      const rest = it.note ?? (mw - lw - 10 > 12 ? it.desc ?? '' : '');
      if (on) {
        g.fill(mx, r, mw, 1, S.inv);
        g.segs(mx, r, [[` ${n}  ${it.icon ?? ' '}  `, S.inv], [padR(it.label, lw), S.inv], [cut(rest, Math.max(0, mw - lw - 10)), S.inv]], mw - 2);
        g.put(mx + mw - 2, r, '▸', S.inv);
      } else g.segs(mx, r, [[` ${n}  `, S.t3], [`${it.icon ?? ' '}  `, S.t2], [padR(it.label, lw), S.t1], [cut(rest, Math.max(0, mw - lw - 10)), S.t3]], mw);
    });
    // with no side columns, the sections go under the menu
    if (!L && !R) { g.clip = [1, W - 1]; sections([...LS, ...RS], 1, W - 2, y + 2 + Math.min(o.items.length, bot - y)); }
    g.clip = null;
    // keys + status
    let kx = 1;
    for (const [k, l] of o.keys ?? [['↑↓', 'MOVE'], ['1-9', 'JUMP'], ['⏎', 'OPEN'], ['Q', 'BACK']]) { if (kx + vis(k) + vis(l) + 4 > W - 1) break; kx += g.segs(kx, keysY, [[` ${k} `, S.invDim], [` ${l}`, S.t2]]) + 2; }
    const it = o.items[sel];
    g.segs(0, statY, [[' ', S.t3], [it.label.toUpperCase(), S.t1b], ['  ·  ', S.t3], [it.desc ?? it.note ?? '', S.t2]], W);
    const rows = []; for (let r = 0; r < H; r++) rows.push(g.row(r));
    let buf = '\x1b[?25l';
    for (let r = 0; r < H; r++) if (rows[r] !== prev[r]) buf += `\x1b[${r + 1};1H${rows[r]}`;
    if (buf.length > 6) out.write(buf);
    prev = rows;
  };
  emitKeypressEvents(inp);
  out.write('\x1b[?1049h\x1b[?25l\x1b[2J');
  if (inp.isTTY) inp.setRawMode(true);
  inp.resume();
  let finish;
  const result = new Promise((r) => { finish = r; });
  const end = (v) => { if (!alive) return; alive = false; finish(v); };
  const onKey = (s, k = {}) => {
    if (k.ctrl && k.name === 'c') { end('__ctrl_c'); return; }
    const n = o.items.length;
    if (k.name === 'up' || k.name === 'k') sel = (sel - 1 + n) % n;
    else if (k.name === 'down' || k.name === 'j' || k.name === 'tab') sel = (sel + 1) % n;
    else if (k.name === 'home') sel = 0;
    else if (k.name === 'end') sel = n - 1;
    else if (k.name === 'return' || k.name === 'enter') return end(o.items[sel].value);
    else if (k.name === 'escape' || k.name === 'q' || k.name === 'backspace') return end(null);
    else if (o.hotkeys && k.name in o.hotkeys) return end(o.hotkeys[k.name]);
    else { const d = Number(s); if (d >= 1 && d <= Math.min(9, n)) return end(o.items[d - 1].value); }
    draw();
  };
  inp.on('keypress', onKey);
  const iv = setInterval(draw, 1000);
  const tk = o.tick ? setInterval(async () => { try { await o.tick(); } catch { /* keep the last data */ } draw(); }, o.every ?? 10_000) : null;
  draw();
  const v = await result;
  clearInterval(iv); if (tk) clearInterval(tk);
  inp.off('keypress', onKey);
  if (inp.isTTY) inp.setRawMode(false);
  inp.pause();
  out.write('\x1b[0m\x1b[2J\x1b[?25h\x1b[?1049l');
  if (v === '__ctrl_c') process.exit(0);
  return v;
}
