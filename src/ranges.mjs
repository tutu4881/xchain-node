// xchain · numbered tokens
// A set of tokens = a sorted list of ranges [from, to] without overlaps:
//   [[1,6],[8,16],[18,100]]  =  #1–#6, #8–#16, #18–#100

export const MAX_RANGES = 64;

// Canonical form: sorted, no overlaps, adjacent ranges merged.
export function isRangeList(list, max = MAX_RANGES) {
  if (!Array.isArray(list) || list.length === 0 || list.length > max) return false;
  let prev = null;
  for (const r of list) {
    if (!Array.isArray(r) || r.length !== 2) return false;
    const [a, b] = r;
    if (!Number.isSafeInteger(a) || !Number.isSafeInteger(b) || a < 1 || b < a) return false;
    if (prev !== null && a <= prev + 1) return false;
    prev = b;
  }
  return true;
}

export function normalize(list) {
  const sorted = list.map(([a, b]) => [a, b]).sort((x, y) => x[0] - y[0]);
  const out = [];
  for (const r of sorted) {
    const last = out[out.length - 1];
    if (last && r[0] <= last[1] + 1) last[1] = Math.max(last[1], r[1]);
    else out.push(r);
  }
  return out;
}

export function intersect(A, B) {
  const out = [];
  for (const [a, b] of A) {
    for (const [c, d] of B) {
      const lo = Math.max(a, c);
      const hi = Math.min(b, d);
      if (lo <= hi) out.push([lo, hi]);
    }
  }
  return normalize(out);
}

export function subtract(A, B) {
  const out = [];
  for (const r of A) {
    let pieces = [r];
    for (const [c, d] of B) {
      const next = [];
      for (const [x, y] of pieces) {
        if (d < x || c > y) { next.push([x, y]); continue; }
        if (x < c) next.push([x, c - 1]);
        if (d < y) next.push([d + 1, y]);
      }
      pieces = next;
    }
    out.push(...pieces);
  }
  return normalize(out);
}

export const count = (list) => list.reduce((n, [a, b]) => n + (b - a + 1), 0);
export const contains = (list, n) => list.some(([a, b]) => a <= n && n <= b);
export const fmt = (list) => list.map(([a, b]) => (a === b ? `#${a}` : `#${a}–#${b}`)).join(', ');

// "7,17,77"  "1-50"  "#1–#6, 90-100"  →  [[1,6],[7,7],…]
export function parse(str) {
  const parts = String(str ?? '').split(',').map((s) => s.trim()).filter(Boolean);
  if (!parts.length) throw new Error('give the tokens, e.g. 7,17,77 or 1-50');
  return normalize(parts.map((p) => {
    const m = p.match(/^#?(\d+)(?:\s*[-–]\s*#?(\d+))?$/);
    if (!m) throw new Error(`cannot read "${p}"`);
    const a = Number(m[1]);
    const b = m[2] ? Number(m[2]) : a;
    if (a < 1 || b < a) throw new Error(`bad range "${p}"`);
    return [a, b];
  }));
}
