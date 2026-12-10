// xchain · the start-up: ~1 s of signal interference on the real XCHAIN logo while the app's real start-up checks run;
// a check's ✓ appears only after it really passed. Then the screen is cleared and the wallet opens.
// Off when the output is not a terminal (pipe, file, CI) or XCHAIN_NO_INTRO is set; any key or Ctrl+C is handled.

// The title, in the ANSI Shadow letter style. Solid blocks are the face, the box lines are its shadow.
export const LOGO_ART = [
  '██╗  ██╗ ██████╗██╗  ██╗ █████╗ ██╗███╗   ██╗',
  '╚██╗██╔╝██╔════╝██║  ██║██╔══██╗██║████╗  ██║',
  ' ╚███╔╝ ██║     ███████║███████║██║██╔██╗ ██║',
  ' ██╔██╗ ██║     ██╔══██║██╔══██║██║██║╚██╗██║',
  '██╔╝ ██╗╚██████╗██║  ██║██║  ██║██║██║ ╚████║',
  '╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝╚═╝  ╚═══╝',
];
export const LOGO_W = [...LOGO_ART[0]].length;

const E = '\x1b[';
const fg = (r, g, b) => `${E}38;2;${r};${g};${b}m`;
const WHITE = fg(255, 255, 255), GREY = fg(102, 102, 102), DIM = fg(48, 48, 48), MID = fg(160, 160, 160), RED = fg(181, 72, 63), GREEN = fg(127, 175, 134), RESET = `${E}0m`;
const BG = `${E}48;2;8;8;8m`;
// paint one logo row: the face white (or a grey level), the shadow lines grey
export const paintRow = (row, face = WHITE, shade = GREY) => row.replace(/█+/g, (m) => face + m).replace(/[╗╔═║╚╝]+/g, (m) => shade + m);

// a small fixed-seed generator: the interference looks the same on every start (polished, not random noise)
function rng(seed) { let s = seed >>> 0; return () => ((s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32); }

// One damaged frame of the logo. i = intensity 0…1. Only the logo's own glyphs are used for corruption.
function damaged(row, r, i, rnd) {
  let chars = [...row];
  if (rnd() < i * 0.9) chars = chars.map((c) => (c !== ' ' && rnd() < i * 0.22 ? '▓▒░█═║'[Math.floor(rnd() * 6)] : c));
  let shift = rnd() < i * 0.7 ? Math.round((rnd() - 0.5) * 10 * i) : 0;
  // a tear: the right part of the row slides further than the left
  if (rnd() < i * 0.45) { const at = 4 + Math.floor(rnd() * (chars.length - 8)); const d = Math.round((rnd() - 0.3) * 6 * i); chars = [...chars.slice(0, at), ...' '.repeat(Math.max(0, d)), ...chars.slice(at + Math.min(0, d) * -1)]; }
  return { text: chars.join(''), shift };
}

/**
 * steps: [{ label, run: async () => detail, delay? }] — real checks; run() throws to report a failure. A check that blocks
 * the CPU (the crypto self-test) gets a delay past the interference, so the frames stay smooth.
 * Returns the results ({ label, ok, detail }) so the caller can act on them.
 */
export async function glitchIntro(steps, { version = '' } = {}) {
  const out = process.stdout;
  let cols = out.columns || 80, rows = out.rows || 24;
  try { const sz = out.getWindowSize?.(); if (sz?.[0] > 0) [cols, rows] = sz; } catch { /* not a tty */ }
  const results = steps.map((s) => ({ label: s.label, ok: null, detail: '' }));
  const runAll = () => Promise.all(steps.map(async (s, k) => {
    await new Promise((r) => setTimeout(r, s.delay ?? 120 + k * 140)); // started one after another, so each line lands on its own
    try { results[k].detail = String((await s.run()) ?? ''); results[k].ok = true; } catch (e) { results[k].detail = e.message; results[k].ok = false; }
  }));
  const fancy = out.isTTY && !process.env.XCHAIN_NO_INTRO && !process.env.NO_COLOR && cols >= LOGO_W + 4 && rows >= 14;
  if (!fancy) { await runAll(); return results; }

  const x0 = Math.max(1, Math.floor((cols - LOGO_W) / 2) + 1), y0 = Math.max(1, Math.floor((rows - 14) / 2));
  const lx = Math.max(1, Math.floor((cols - 56) / 2) + 1);
  let skip = false; const onData = () => { skip = true; };
  const wasRaw = process.stdin.isTTY && process.stdin.isRaw;
  const onCtrlC = (b) => { if (b[0] === 3) { restore(); out.write(`${E}2J${E}H`); process.exit(130); } };
  const restore = () => { process.stdin.off('data', onData); process.stdin.off('data', onCtrlC); if (process.stdin.isTTY && !wasRaw) process.stdin.setRawMode(false); process.stdin.pause(); out.write(`${RESET}${E}?25h`); };
  const onExit = () => restore();
  process.once('exit', onExit);
  if (process.stdin.isTTY) { process.stdin.setRawMode(true); process.stdin.resume(); process.stdin.on('data', onCtrlC); process.stdin.on('data', onData); }

  const rnd = rng(0x5eed);
  const at = (y, x) => `${E}${y};${x}H`;
  const blank = (y) => `${at(y, 1)}${BG}${E}2K`;
  const t0 = Date.now(), GLITCH = 620, MIN = 1000, MAX = 1900;
  const work = runAll();
  let done = false; work.then(() => { done = true; });
  out.write(`${E}?25l${BG}${E}2J`);
  for (let f = 0; ; f++) {
    const t = Date.now() - t0;
    const i = skip ? 0 : t < GLITCH ? Math.max(0, 1 - t / GLITCH) ** 0.7 : 0;
    let s = '';
    // frame 0 and 3: the whole screen flickers (a short bright line sweep, like a CRT re-sync)
    const flicker = !skip && (f === 1 || f === 4);
    for (let r = 0; r < LOGO_ART.length; r++) {
      const y = y0 + r;
      if (i > 0) {
        const { text, shift } = damaged(LOGO_ART[r], r, i, rnd);
        const face = flicker ? MID : r === (f * 3) % 6 && i > 0.5 ? DIM : WHITE;
        const accent = f === 2 && r === 2 ? RED : null; // one red line for one frame, nothing more
        s += blank(y) + at(y, Math.max(1, x0 + shift)) + (accent ? accent + text : paintRow(text, face, i > 0.6 ? DIM : GREY));
      } else s += blank(y) + at(y, x0) + paintRow(LOGO_ART[r]);
    }
    // the line under the logo
    const sub = `post-quantum ledger · ML-DSA-87 + Ed25519${version ? ` · v${version}` : ''}`;
    s += blank(y0 + 7) + at(y0 + 7, Math.max(1, Math.floor((cols - sub.length) / 2) + 1)) + (i > 0.3 ? DIM : GREY) + sub;
    // the real checks, each with its true state
    const sp = '⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏'[f % 10];
    results.forEach((res, k) => {
      const y = y0 + 9 + k;
      const mark = res.ok === null ? MID + sp : res.ok ? GREEN + '✓' : RED + '✗';
      s += blank(y) + at(y, lx) + `${mark} ${WHITE}${res.label.padEnd(9)}${GREY}${(res.ok === null ? '…' : res.detail).slice(0, 44)}`;
    });
    out.write(s + RESET);
    if ((done && t >= MIN) || t >= MAX || (skip && done)) break;
    await new Promise((r) => setTimeout(r, i > 0 ? 45 : 70));
  }
  // a check still running after the time is up is not shown as passed: it keeps going in the background
  await new Promise((r) => setTimeout(r, skip ? 0 : 220));
  restore(); process.off('exit', onExit);
  out.write(`${RESET}${E}2J${E}3J${E}H`);
  return results;
}
