// xchain command center · NETWORK data: polled from the xchain node the wallet uses (GET /stats, /status, /recent).
// Everything shown comes from those answers or from what this app itself observed since it started; nothing is made up.
const HIST = 240;

export function createNetMon({ nodes, every = 3000 } = {}) {
  const s = {
    online: false, node: null, latency: null, latHist: [], error: null, lastOk: 0, since: Date.now(),
    stats: null, status: null, recent: [], seals: new Map(), events: [], polls: 0,
  };
  let list = nodes(), timer = null, stopped = false, tick = 0;
  const get = async (path) => {
    let lastErr;
    for (const n of [...new Set([s.node, ...list].filter(Boolean))]) {
      const t0 = performance.now();
      try {
        const r = await fetch(n + path, { signal: AbortSignal.timeout(6000) });
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        const j = await r.json();
        s.node = n; return { j, ms: performance.now() - t0 };
      } catch (e) { lastErr = e; }
    }
    throw lastErr ?? new Error('no node configured');
  };
  const poll = async () => {
    list = nodes();
    try {
      const [st, ss] = await Promise.all([get('/stats'), get('/status')]);
      s.stats = st.j; s.status = ss.j; s.online = true; s.error = null; s.lastOk = Date.now(); s.polls++;
      s.latency = Math.min(st.ms, ss.ms); s.latHist.push(s.latency); if (s.latHist.length > HIST) s.latHist.shift();
      for (const x of ss.j.seals ?? []) s.seals.set(x.h, x);
      if (s.stats?.lastSeal) s.seals.set(s.stats.lastSeal.h, { ...s.seals.get(s.stats.lastSeal.h), ...s.stats.lastSeal });
      if (s.seals.size > HIST) for (const h of [...s.seals.keys()].sort((a, b) => a - b).slice(0, s.seals.size - HIST)) s.seals.delete(h);
      const seen = new Set(s.events.map((e) => e.t + e.msg));
      for (const e of ss.j.events ?? []) if (!seen.has(e.t + e.msg)) s.events.push(e);
      s.events.sort((a, b) => a.t - b.t); if (s.events.length > 400) s.events.splice(0, s.events.length - 400);
      if (tick++ % 4 === 0) { try { s.recent = (await get('/recent')).j.items ?? []; } catch { /* keep the last list */ } }
    } catch (e) { s.online = false; s.error = e.message; }
  };
  const loop = async () => { if (stopped) return; await poll(); listeners.forEach((f) => f()); if (!stopped) timer = setTimeout(loop, every); };
  const listeners = new Set();
  return {
    snap: () => s,
    onUpdate: (f) => listeners.add(f),
    refresh: () => { clearTimeout(timer); loop(); },
    start() { stopped = false; loop(); },
    stop() { stopped = true; clearTimeout(timer); },
  };
}

// Derived figures, each from real data: what the node says, or what this app saw while it ran.
export function derive(s) {
  const seals = [...s.seals.values()].filter((x) => x.time).sort((a, b) => a.h - b.h);
  const st = s.status, stake = st?.stake, cons = st?.consensus;
  const set = (stake?.set ?? []).map((v) => ({ name: v.name, weight: v.weight, turns: v.turns ?? null, misses: v.misses ?? null, commission: v.commission ?? null }));
  const total = cons?.totalWeight || set.reduce((n, v) => n + v.weight, 0);
  const gaps = seals.slice(1).map((x, i) => (x.time - seals[i].time) / 1000).filter((g) => g > 0);
  const span = seals.length > 1 ? (seals.at(-1).time - seals[0].time) / 60000 : 0;
  const xs = seals.reduce((n, x) => n + (x.xs ?? 0), 0);
  return {
    seals, set, total, quorum: cons?.quorum ?? null, proposer: cons?.proposer ?? null, round: cons?.round ?? 0,
    jailed: stake?.jailed?.length ?? 0, benched: stake?.benched?.length ?? 0,
    epoch: stake?.epoch ?? s.stats?.epoch ?? null, epochLeftMs: stake?.epochLeftMs ?? null, epochMs: stake?.epochMs ?? null,
    peers: st?.peers ?? [], pending: st?.pending ?? null, synced: st ? st.final === st.xs && !(cons?.futureSeals > 0) : null,
    gaps, xsPerMin: span > 0 ? xs / span : null, xsSeen: xs, sealsSeen: seals.length,
  };
}
