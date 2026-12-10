// xchain command center · SYSTEM data: only what the operating system really reports (no invented values).
// Sampled once a second; the UI reads snap(). Zero dependencies.
import { cpus, totalmem, freemem, hostname, type, release, arch, loadavg, platform } from 'node:os';
import { statfsSync, readdirSync, statSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

const HIST = 240;

export function createSysMon({ home, every = 1000 } = {}) {
  let prevCpu = cpus().map((c) => c.times), prevProc = process.cpuUsage(), prevAt = Date.now();
  const s = {
    host: hostname(), os: `${type()} ${release()}`, arch: arch(), node: process.version, cores: cpus().length,
    model: (cpus()[0]?.model ?? '').replace(/\(R\)|\(TM\)|CPU|Processor|@.*$|\s+\d+-Core.*$/gi, '').replace(/\s+/g, ' ').trim(),
    cpu: 0, perCore: [], cpuHist: [], temp: null, load: null,
    mem: { total: totalmem(), free: freemem() }, disk: null, dataBytes: null, dataFiles: 0,
    proc: { pid: process.pid, rss: 0, heap: 0, cpu: 0 }, started: Date.now(),
  };
  const sample = () => {
    const now = cpus().map((c) => c.times);
    const per = now.map((t, i) => {
      const p = prevCpu[i] ?? t;
      const busy = (t.user - p.user) + (t.nice - p.nice) + (t.sys - p.sys) + (t.irq - p.irq);
      const all = busy + (t.idle - p.idle);
      return all > 0 ? busy / all : 0;
    });
    prevCpu = now;
    s.perCore = per;
    s.cpu = per.length ? per.reduce((a, b) => a + b, 0) / per.length : 0;
    s.cpuHist.push(s.cpu); if (s.cpuHist.length > HIST) s.cpuHist.shift();
    s.mem = { total: totalmem(), free: freemem() };
    if (platform() !== 'win32') s.load = loadavg();
    const at = Date.now(), pu = process.cpuUsage(prevProc);
    s.proc.cpu = (pu.user + pu.system) / 1000 / Math.max(1, at - prevAt); prevProc = process.cpuUsage(); prevAt = at;
    const m = process.memoryUsage(); s.proc.rss = m.rss; s.proc.heap = m.heapUsed;
    s.temp = readTemp();
  };
  const slow = () => {
    try { const f = statfsSync(home); s.disk = { total: f.blocks * f.bsize, free: f.bavail * f.bsize, path: home }; }
    catch { try { const f = statfsSync(process.cwd()); s.disk = { total: f.blocks * f.bsize, free: f.bavail * f.bsize, path: process.cwd() }; } catch { s.disk = null; } }
    const d = dirSize(home); s.dataBytes = d.bytes; s.dataFiles = d.files;
  };
  let t1, t2;
  return {
    snap: () => s,
    start() { sample(); slow(); t1 = setInterval(sample, every); t2 = setInterval(slow, 30_000); t1.unref?.(); t2.unref?.(); },
    stop() { clearInterval(t1); clearInterval(t2); },
  };
}

// CPU temperature: Linux exposes it in /sys; Windows and macOS do not give it to a normal process → null ("n/a").
function readTemp() {
  if (platform() !== 'linux') return null;
  try {
    let best = null;
    for (const z of readdirSync('/sys/class/thermal')) {
      if (!z.startsWith('thermal_zone')) continue;
      const v = Number(readFileSync(`/sys/class/thermal/${z}/temp`, 'utf8')) / 1000;
      if (Number.isFinite(v) && v > 0 && v < 130) best = Math.max(best ?? 0, v);
    }
    return best;
  } catch { return null; }
}

function dirSize(dir, depth = 0) {
  let bytes = 0, files = 0;
  try {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const p = join(dir, e.name);
      if (e.isDirectory() && depth < 4) { const r = dirSize(p, depth + 1); bytes += r.bytes; files += r.files; }
      else if (e.isFile()) { try { bytes += statSync(p).size; files++; } catch { /* gone */ } }
    }
  } catch { /* no dir yet */ }
  return { bytes, files };
}
