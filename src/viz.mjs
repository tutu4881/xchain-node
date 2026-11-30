// xchain · drawing of the X-crossing lattice (SVG)
//
//   horizontal lanes      = accounts
//   grey straight line    = account line (prev → X)
//   coloured curve        = token line (parent → X), colour = tokens
//   ✕                     = X, the point where lines cross
//   dashed                = where the tokens are now (not spent yet)
//   red ✕                 = rejected conflict
//
// renderSVG — a self-contained <svg> (styles inside, classes prefixed lx-), can be embedded.
// renderHTML — a separate page with a legend.

import { outputsOf, senderOf } from './x.mjs';
import { subtract, fmt } from './ranges.mjs';

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const clip = (s, n = 22) => (s.length > n ? s.slice(0, n - 1) + '…' : s);
const hue = (ranges) => (ranges[0][0] * 47 + 200) % 360;

const SVG_STYLE = `
  .lx { --lx-bg:#0d0f13; --lx-panel:#151821; --lx-line:#262b36; --lx-text:#dde2ea; --lx-mute:#7b8494; --lx-bad:#ff5d5d; --lx-acc:#9aa3b2;
        font:13px ui-monospace,Consolas,monospace; background:var(--lx-bg); }
  .lx-lane { stroke:var(--lx-line); stroke-width:1; stroke-dasharray:2 6; }
  .lx-laneName { fill:var(--lx-mute); font-size:12px; }
  .lx-acc { stroke:var(--lx-acc); stroke-width:3; fill:none; opacity:.55; }
  .lx-tok { stroke-width:2.5; fill:none; opacity:.9; }
  .lx-bad { stroke:var(--lx-bad) !important; stroke-dasharray:6 5; }
  .lx-clash { stroke:var(--lx-bad); stroke-width:1.5; fill:none; stroke-dasharray:3 4; opacity:.8; }
  .lx-tail { stroke:var(--lx-mute); stroke-width:1.5; fill:none; stroke-dasharray:4 4; }
  .lx-tailDot { fill:var(--lx-mute); }
  .lx-tailLabel { fill:var(--lx-mute); font-size:11px; }
  .lx-tokLabel { font-size:11px; text-anchor:middle; paint-order:stroke; stroke:var(--lx-bg); stroke-width:4px; }
  .lx-cap { fill:var(--lx-mute); font-size:11px; text-anchor:middle; paint-order:stroke; stroke:var(--lx-bg); stroke-width:4px; }
  .lx-badText { fill:var(--lx-bad); }
  .lx-node circle { fill:var(--lx-panel); stroke:var(--lx-text); stroke-width:1.5; }
  .lx-node path { stroke:var(--lx-text); stroke-width:3; stroke-linecap:round; }
  .lx-node rect { fill:var(--lx-text); }
  .lx-node.lx-gen circle { stroke:#f0c060; } .lx-node.lx-gen rect { fill:#f0c060; }
  .lx-node.lx-badNode circle, .lx-node.lx-badNode path { stroke:var(--lx-bad); }
  .lx-node.lx-finalNode circle { stroke:#3ecf8e; }
  .lx-seal { fill:none; stroke:#3ecf8e; stroke-width:1.5; opacity:.6; stroke-dasharray:3 3; }
  .lx-node { cursor:help; }`;

// opts.final    — Set of ids of final X (green ring)
// opts.rejected — Set of ids of X that lost to a seal
export function renderSVG(lattice, nameOf, opts = {}) {
  const isFinal = (id) => Boolean(opts.final?.has(id));
  const isRejected = (id) => Boolean(opts.rejected?.has(id));
  const COL = 150;
  const LANE = 96;
  const LEFT = 130;
  const TOP = 50;

  // lanes: genesis + accounts in order of appearance
  const lanes = ['genesis'];
  const addLane = (a) => { if (a && !lanes.includes(a)) lanes.push(a); };
  for (const id of lattice.order) {
    const x = lattice.xs.get(id);
    addLane(senderOf(x));
    addLane(x.to);
  }
  for (const c of lattice.conflicts) { addLane(senderOf(c.x)); addLane(c.x.to); }
  const laneY = (a) => TOP + lanes.indexOf(a) * LANE;

  const pos = new Map();
  lattice.order.forEach((id, k) => {
    const x = lattice.xs.get(id);
    pos.set(id, { x: LEFT + k * COL, y: x.genesis ? laneY('genesis') : laneY(senderOf(x)) });
  });
  const conflictCol0 = lattice.order.length + 0.6;
  const CONFLICT_STEP = 1.6; // conflict captions are long — give them more room
  lattice.conflicts.forEach((c, k) => {
    pos.set(c.x.z, { x: LEFT + (conflictCol0 + k * CONFLICT_STEP) * COL, y: laneY(senderOf(c.x)) });
  });

  const width = Math.round(LEFT + (conflictCol0 + lattice.conflicts.length * CONFLICT_STEP + 0.4) * COL + 40);
  const height = TOP + lanes.length * LANE;
  const g = { lanes: [], acc: [], tok: [], tails: [], nodes: [], labels: [] };

  lanes.forEach((a, k) => {
    const y = TOP + k * LANE;
    g.lanes.push(`<line x1="${LEFT - 40}" y1="${y}" x2="${width - 20}" y2="${y}" class="lx-lane"/>`);
    g.lanes.push(`<text x="16" y="${y + 4}" class="lx-laneName">${esc(a === 'genesis' ? 'genesis' : nameOf(a))}</text>`);
  });

  const curve = (a, b) => {
    const dx = Math.max(40, (b.x - a.x) * 0.5);
    return `M${a.x},${a.y} C${a.x + dx},${a.y} ${b.x - dx},${b.y} ${b.x},${b.y}`;
  };

  const drawX = (x, conflict = null) => {
    const p = pos.get(x.z);
    if (!x.genesis && x.prev && pos.has(x.prev)) {
      const q = pos.get(x.prev);
      g.acc.push(`<path d="M${q.x},${q.y} L${p.x},${p.y}" class="lx-acc${conflict ? ' lx-bad' : ''}"/>`);
    }
    if (!x.genesis) {
      for (const m of x.moves) {
        const q = pos.get(m.parent);
        if (!q) continue;
        const h = hue(m.ranges);
        g.tok.push(`<path d="${curve(q, p)}" class="lx-tok${conflict ? ' lx-bad' : ''}" style="stroke:hsl(${h} 75% 62%)"/>`);
        g.labels.push(`<text x="${(q.x + p.x) / 2}" y="${(q.y + p.y) / 2 - 6}" class="lx-tokLabel" style="fill:hsl(${h} 80% 72%)">${esc(clip(fmt(m.ranges)))}</text>`);
      }
    }
    const s = 9;
    const cls = conflict ? 'lx-node lx-badNode' : x.genesis ? 'lx-node lx-gen' : isFinal(x.z) ? 'lx-node lx-finalNode' : 'lx-node';
    if (!x.genesis && !conflict && isFinal(x.z)) g.nodes.push(`<circle cx="${p.x}" cy="${p.y}" r="20" class="lx-seal"/>`);
    const tip = x.genesis
      ? `genesis\nz = ${x.z}\nissued: ${fmt(x.ranges)}`
      : `X: ${nameOf(senderOf(x))} → ${nameOf(x.to)}\nseq ${x.seq}\ntokens: ${fmt(outputsOf(x))}\nz = ${x.z}\ni = ${x.i}\n${isFinal(x.z) ? '🔏 final (under a seal)' : conflict ? '' : '⏳ not sealed yet'}${conflict ? `\n⚔ ${conflict}` : ''}`;
    g.nodes.push(`<g class="${cls}"><title>${esc(tip)}</title><circle cx="${p.x}" cy="${p.y}" r="15"/>${x.genesis
      ? `<rect x="${p.x - 6}" y="${p.y - 6}" width="12" height="12"/>`
      : `<path d="M${p.x - s},${p.y - s} L${p.x + s},${p.y + s} M${p.x + s},${p.y - s} L${p.x - s},${p.y + s}"/>`}</g>`);
    const cap = x.genesis ? `issue ${fmt(x.ranges)}` : `${nameOf(senderOf(x))} → ${nameOf(x.to)}  · seq ${x.seq}`;
    g.labels.push(`<text x="${p.x}" y="${p.y + 32}" class="lx-cap${conflict ? ' lx-badText' : ''}">${esc(cap)}</text>`);
    if (conflict) {
      const [what, ...why] = conflict.split(':');
      g.labels.push(`<text x="${p.x}" y="${p.y + 46}" class="lx-cap lx-badText">${esc(what)}</text>`);
      if (why.length) g.labels.push(`<text x="${p.x}" y="${p.y + 60}" class="lx-cap lx-badText">${esc(clip(why.join(':').trim(), 30))}</text>`);
    }
  };

  for (const id of lattice.order) drawX(lattice.xs.get(id));
  for (const c of lattice.conflicts) {
    drawX(c.x, isRejected(c.x.z) ? `rejected by a seal: ${c.msg.split(':')[0]}` : c.msg);
    const a = pos.get(c.existing);
    const b = pos.get(c.x.z);
    if (a) g.acc.push(`<path d="${curve(a, b)}" class="lx-clash"/>`);
  }

  for (const id of lattice.order) {
    const x = lattice.xs.get(id);
    const rest = subtract(outputsOf(x), lattice.spentOf(id));
    if (!rest.length) continue;
    const p = pos.get(id);
    const end = { x: p.x + COL * 0.55, y: laneY(x.to) };
    g.tails.push(`<path d="${curve(p, end)}" class="lx-tail"/>`);
    g.tails.push(`<circle cx="${end.x}" cy="${end.y}" r="4" class="lx-tailDot"/>`);
    g.labels.push(`<text x="${end.x + 8}" y="${end.y - 8}" class="lx-tailLabel">${esc(clip(fmt(rest), 26))}</text>`);
  }

  return `<svg class="lx" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" xmlns="http://www.w3.org/2000/svg">
<style>${SVG_STYLE}</style>
${[...g.lanes, ...g.tails, ...g.acc, ...g.tok, ...g.nodes, ...g.labels].join('\n')}
</svg>`;
}

export function renderHTML(lattice, nameOf, title = 'xchain · X lattice') {
  return `<!doctype html>
<html lang="uk"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title>
<style>
  * { box-sizing: border-box; }
  body { margin:0; background:#0d0f13; color:#dde2ea; font:13px/1.45 ui-monospace,Consolas,monospace; }
  header { padding:16px; border-bottom:1px solid #262b36; }
  h1 { margin:0 0 6px; font-size:17px; }
  .legend { display:flex; flex-wrap:wrap; gap:6px 18px; color:#7b8494; }
  .legend b { font-weight:400; color:#dde2ea; }
  .wrap { overflow:auto; padding:8px 0 24px; }
  svg { display:block; }
</style></head>
<body>
<header>
  <h1>${esc(title)}</h1>
  <div class="legend">
    <span><b>✕</b> transfer: lines crossing</span>
    <span><b style="color:#9aa3b2">━</b> account line</span>
    <span><b style="color:hsl(260 75% 62%)">━</b> token line</span>
    <span><b>┅</b> where the tokens are now</span>
    <span><b style="color:#3ecf8e">◯</b> final (under a seal)</span>
    <span><b style="color:#ff5d5d">✕</b> rejected conflict</span>
    <span>hover over a ✕ to see the details</span>
  </div>
</header>
<div class="wrap">${renderSVG(lattice, nameOf)}</div>
</body></html>`;
}
