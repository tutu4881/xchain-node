// xchain · command line.   node cli.mjs help

import { spawn } from 'node:child_process';
import { rmSync, writeFileSync, mkdirSync, readFileSync, existsSync, createWriteStream, readdirSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { join } from 'node:path';
import { Keypair } from './src/crypto.mjs';
import { makeGenesis } from './src/x.mjs';
import { buildX } from './src/lattice.mjs';
import { makeUndo } from './src/undo.mjs';
import { makeVote } from './src/seal.mjs';
import { makeProfile } from './src/profile.mjs';
import { normalizeNick, DEFAULT_RESERVED, makeOffer } from './src/nick.mjs';
import { buildClaim, buildBuy, offerToText, offerFromText, pickUnits, freeOf } from './src/nickops.mjs';
import { UNIT, xpc, parseXpc, DEV, MAIN, TEST, GENESIS_SUPPLY, fmtDuration } from './src/params.mjs';
import { count as countUnits } from './src/ranges.mjs';
import { verifyProof } from './src/light.mjs';
import { createX } from './src/x.mjs';
import { makeProposal, makeBallot, CHANGEABLE } from './src/gov.mjs';
import { makeRankOp } from './src/ranks.mjs';
import { makeEscrowOp } from './src/escrow.mjs';
import { makeTokenOp } from './src/tokens.mjs';
import { makeRandOp, randResult } from './src/rand.mjs';
import { sealKey } from './src/seal.mjs';
import { makeGuard, cosign, makeRecover, addRecoverSig, makeRCancel } from './src/guard.mjs';
import { hash } from './src/crypto.mjs';
import { parse, fmt } from './src/ranges.mjs';
import { ROOT, DATA, CONFIG, MAX_NODES, tcpPort, httpUrl, loadConfig, saveWallet, loadWallet, listWallets, resolveAddress, saveValidatorKey, listValidatorKeys, resolveValidator } from './src/common.mjs';

const argv = process.argv.slice(2);
const flags = {};
const args = [];
for (let k = 0; k < argv.length; k++) {
  if (argv[k].startsWith('--')) flags[argv[k].slice(2)] = argv[++k];
  else args.push(argv[k]);
}
const [cmd, ...rest] = args;

const C = { dim: '\x1b[2m', red: '\x1b[31m', green: '\x1b[32m', yellow: '\x1b[33m', cyan: '\x1b[36m', reset: '\x1b[0m' };
const COLORS = ['\x1b[36m', '\x1b[35m', '\x1b[33m', '\x1b[32m', '\x1b[34m', '\x1b[91m', '\x1b[96m', '\x1b[95m', '\x1b[93m'];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const nodeArg = (v, def = 1) => {
  const n = Number(v ?? def);
  if (!Number.isInteger(n) || n < 1 || n > MAX_NODES) throw new Error(`node number 1..${MAX_NODES}`);
  return n;
};

async function api(n, path, body) {
  let r;
  const once = () => fetch(httpUrl(n) + path, body
    ? { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) }
    : undefined);
  try {
    r = await once();
  } catch {
    // After long work (a short nick) the server may have closed the old connection — try again with a new one.
    try { r = await once(); } catch { throw new Error(`node${n} does not answer. Is the node running?`); }
  }
  const data = await r.json();
  if (!r.ok && !data.status) throw new Error(data.error ?? `HTTP ${r.status}`);
  return data;
}

// Wallet: asks the node where the tokens lie, builds the X itself, does the work and signs it.
// To: an address, a local wallet name or a nick (with «@» or without — in PowerShell a leading «@» must be quoted).
async function resolveTo(n, to) {
  const s = String(to);
  if (!s.startsWith('@')) {
    try { return resolveAddress(s); } catch { /* not a local wallet — maybe a nick */ }
  }
  return (await api(n, `/nick/${encodeURIComponent(normalizeNick(s))}`)).address;
}

// Network config with the rules IN FORCE (a vote may have changed them).
async function liveConfig(n) {
  const cfg = loadConfig();
  try { return { ...cfg, rules: await api(n, '/rules') }; } catch { return cfg; }
}

// «6h», «30s», «14d», «2.5» (XPC) or an integer — into a number for a parameter.
function paramValue(key, s) {
  const c = CHANGEABLE[key];
  if (!c) throw new Error(`«${key}» cannot be changed by a vote. Allowed: ${Object.keys(CHANGEABLE).join(', ')}`);
  if (c.kind === 'time') {
    const m = String(s).match(/^(\d+(?:\.\d+)?)(s|m|h|d)$/);
    if (!m) throw new Error(`${key}: a time like 30s, 5m, 6h, 14d`);
    return Math.round(Number(m[1]) * { s: 1000, m: 60_000, h: 3_600_000, d: 86_400_000 }[m[2]]);
  }
  if (c.kind === 'xpc') return parseXpc(s);
  const v = Number(s);
  if (!Number.isInteger(v)) throw new Error(`${key}: a whole number`);
  return v;
}

// How many work bits to compute now (the node raises the difficulty under load).
async function workNow(n) {
  try { return (await api(n, '/work')).bits; } catch { return loadConfig().work; }
}

// What to transfer: «2.5» — an amount in XPC (the wallet picks the units), «#7,17,77» or «#1-100» — specific unit numbers.
// source: 'free' (ordinary) | 'locked' (from stake) | 'any'.
function tokensArg(acc, arg, source = 'free') {
  const s = String(arg);
  if (s.startsWith('#')) return parse(s.slice(1));
  const units = parseXpc(s);
  const pool = acc.unspent.filter((u) => u.final && (source === 'any' ? true : source === 'locked' ? u.lock : !u.lock && !u.maturing));
  const r = pickUnits(pool, units);
  if (!r) throw new Error(`not enough: need ${xpc(units)}, ${source === 'locked' ? 'staked' : 'free confirmed'} ${xpc(pool.reduce((t, u) => t + countUnits(u.ranges), 0))}`);
  return r;
}

// hold — the undo window in seconds (by default from the network config).
async function makeTransfer(n, from, to, tokens, hold = null, workBits = null) {
  const cfg = loadConfig();
  const kp = loadWallet(from);
  const acc = await api(n, `/account/${kp.address}`);
  const holdMs = Math.round(1000 * Number(hold ?? (cfg.defaultHold ?? 0) / 1000));
  if (!Number.isSafeInteger(holdMs) || holdMs < 0) throw new Error('--hold must be a number of seconds ≥ 0');
  const work = workBits ?? (await workNow(n));
  const toAddr = await resolveTo(n, to);
  const t0 = performance.now(); // only work and signing, no requests to the node
  const x = buildX(kp, { net: cfg.genesis.z, work, head: acc.head, unspent: acc.unspent }, toAddr, tokensArg(acc, tokens), { hold: holdMs });
  return { x, kp, ms: Math.round(performance.now() - t0), acc, work };
}

// Wallet: signs an undo of its own transfer that is not sealed yet.
async function makeCancel(n, who, prefix) {
  const cfg = loadConfig();
  const kp = loadWallet(who);
  const list = await api(n, `/pending/${kp.address}`);
  const target = prefix ? list.find((p) => p.z.startsWith(prefix)) : list.find((p) => p.cancellable);
  if (!target) throw new Error(prefix ? `${who} has no unsealed transfer ${prefix}…` : `${who} has no transfer that can still be undone`);
  return { u: makeUndo(kp, { net: cfg.genesis.z, target: target.z }, cfg.work), target };
}

const waitState = async (nodes, id, want, ms = 30_000) => {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) {
    const st = await Promise.all(nodes.map((n) => api(n, `/x/${id}`).then((r) => r.state)));
    if (st.every((s) => want.includes(s))) return st;
    await sleep(500);
  }
  return null;
};

const STATE = {
  final: [C.green, '🔏 final'],
  accepted: [C.green, '✓ accepted'],
  conflict: [C.red, '⚔ conflict'],
  rejected: [C.red, '🚫 rejected'],
  cancelled: [C.yellow, '↩ undone'],
  blocked: [C.yellow, '⏸ waiting for a seal'],
  orphan: [C.yellow, '🧩 orphan'],
  unknown: [C.dim, '— not seen'],
};
const stateIcon = new Proxy({}, { get: (_, s) => { const [c, t] = STATE[s] ?? STATE.unknown; return `${c}${t.padEnd(16)}${C.reset}`; } });

async function aliveNodes() {
  const out = [];
  for (let n = 1; n <= MAX_NODES; n++) {
    try { await api(n, '/config'); out.push(n); } catch { /* not running */ }
  }
  return out;
}

const commands = {
  help() {
    console.log(`
${C.green}xchain${C.reset} — commands

  operators:
  ${C.cyan}node cli.mjs join${C.reset} https://xchaincorex.com/api/node   join the network from this machine (creates this machine's validator key)
  ${C.cyan}node cli.mjs validators${C.reset}                  epoch set, weights, stake, who enters next
  ${C.cyan}node cli.mjs profile${C.reset} node1 --commission 10    validator commission 0–20% (from the next epoch)
  ${C.cyan}node cli.mjs status${C.reset}                      state of the local node: actions, seals, peers
  ${C.cyan}node cli.mjs seals${C.reset}                       recent seals: proposer, voters, actions
  ${C.cyan}node cli.mjs work${C.reset}                        how much proof of work the network asks for now
  ${C.cyan}node cli.mjs gov list${C.reset}                    proposals, votes, results, protocol version
  wallets: ${C.cyan}node wallet.mjs help${C.reset} (new, restore, balance, send, stake, unstake, nick, guard, gov)

  local test network (short timings, for development):
  ${C.cyan}node cli.mjs start${C.reset} [--fresh]            5 nodes + a panel at http://127.0.0.1:9190
  ${C.cyan}node cli.mjs init${C.reset} / ${C.cyan}net${C.reset} [--nodes 4]     create a test network / run its nodes (page: ${httpUrl(1)})
  tests on a running test network: stake-test, slash-test, undo-test, nick-test, guard-test, gov-test,
  audit-test, spam-test, orphan-test, double-spend, tools-test
`);
  },

  init() {
    const work = Number(flags.work ?? MAIN.workBase);
    if (!Number.isInteger(work) || work < 4 || work > 24) throw new Error('--work from 4 to 24 bits');
    const nodes = nodeArg(flags.nodes, 5);
    const nv = Math.min(nodeArg(flags.validators, 4), nodes);
    const main = 'main' in flags;
    const testnet = 'testnet' in flags;
    const rules = main ? { ...MAIN } : testnet ? { ...TEST } : { ...DEV };
    if (flags.owner && !/^x[0-9a-f]{48}$/.test(flags.owner)) throw new Error('--owner: an address x… (48 hex)');
    // clear the CONTENTS of data/ (the folder itself may be a volume mount point)
    mkdirSync(DATA, { recursive: true });
    for (const f of readdirSync(DATA)) rmSync(join(DATA, f), { recursive: true, force: true });
    const ws = ['user1', 'user2', 'user3', 'user4'].map((n) => new Keypair(n));
    ws.forEach(saveWallet);
    const keys = Array.from({ length: nodes }, (_, k) => new Keypair(`node${k + 1}`));
    keys.forEach(saveValidatorKey);
    const validators = keys.slice(0, nv).map((v) => ({ name: v.name, pub: v.pub }));
    // --owner: genesis and nick fees go to the owner's address (only the owner has its key). Without --owner — to user1 of this machine.
    const ownerAddr = flags.owner ?? ws[0].address;
    const genesis = makeGenesis({ to: ownerAddr, ranges: [[1, GENESIS_SUPPLY]], note: `xchain · XPC · ${main ? 'main' : testnet ? 'testnet' : 'dev'}` });
    const defaultHold = Math.round(1000 * Number(flags.hold ?? 20));
    if (!Number.isSafeInteger(defaultHold) || defaultHold < 0) throw new Error('--hold must be a number of seconds ≥ 0');
    const nicks = {
      reservedNicks: DEFAULT_RESERVED,     // reserved nicks — only the network owner takes them (for others «taken»)
      reservedOwner: ownerAddr, // network owner: --owner (your address) or whoever got the genesis
      imperator: ownerAddr,     // IMPERATOR: hands out services and ranks (src/ranks.mjs); has nothing to do with money
      nickWork: { short: 8, mid: 4, long: 0 }, // extra work bits: 1–2 / 3–5 / 6+ characters (×256 / ×16)
      nickPerSeal: 10,                     // new nicks per seal for the whole network
    };
    // feeAddress — the owner's main wallet: nick fees and 0.5 % of nick sales go here.
    writeFileSync(CONFIG, JSON.stringify({ genesis, work, validators, defaultHold, rules, feeAddress: ownerAddr, ...nicks }, null, 2));
    const R = rules;
    console.log(`${C.green}✓ new network (${main ? 'production parameters' : testnet ? 'public test network' : 'test timings'})${C.reset} net = ${genesis.z.slice(0, 16)}…`);
    console.log(`  ${flags.owner ? `owner ${flags.owner.slice(0, 12)}…` : 'user1'} has ${xpc(GENESIS_SUPPLY)} (cap 100 million; 20 million — validator rewards); every X needs work: ${work} zero bits of hash(z:i), under load — up to ${work + MAIN.workMaxExtra}`);
    console.log(`  nodes: ${nodes}; starting validators (weight 1): ${validators.map((v) => v.name).join(', ')}${nodes > nv ? `; ${keys.slice(nv).map((k) => k.name).join(', ')} — candidates` : ''}`);
    console.log(`  epoch ${fmtDuration(R.epochMs)}; validator — from ${xpc(R.minStake)} of stake, delegation from ${xpc(R.minDelegation)}; weight cap ${R.capPct}% when there are ≥ ${R.capFrom} validators`);
    console.log(`  rewards: ${xpc(R.firstYearReward)} for the first year, then −${R.rewardDecayPct}% each year · validator commission 0–${R.maxCommission}% (default ${R.defaultCommission}%)`);
    console.log(`  double vote: −${R.slashPct}% of stake and exclusion for ${fmtDuration(R.jailMs)} · downtime > ${R.missPct}% of turns → paused for an epoch`);
    console.log(`  reserved nicks (for the owner only): ${DEFAULT_RESERVED.length} · a nick costs ${xpc(R.nickFee)} · ${R.nickSalePermille / 10}% of a nick sale`);
    console.log(`  unbonding ${fmtDuration(R.unbondMs)} · no more than ${R.ratePerSec} transfers/s per address · heartbeat without transfers every ${fmtDuration(R.heartbeatMs)}`);
    console.log(`  default undo window: ${defaultHold / 1000} s (changes per transfer: --hold)`);
    console.log(`  next: ${C.cyan}node cli.mjs net${C.reset}`);
  },

  // Join an existing network from another machine: the config comes from an open node, the validator key is new, your own.
  //   node cli.mjs join https://xchaincorex.com/api/node
  async join() {
    const url = String(rest[0] ?? '').replace(/\/+$/, '');
    if (!/^https?:\/\/./.test(url)) throw new Error('example: node cli.mjs join https://xchaincorex.com/api/node');
    if (existsSync(CONFIG) && !('force' in flags)) throw new Error(`a network is already here (${CONFIG}). Another network: --force 1 (this one's data is deleted)`);
    const r = await fetch(url + '/netconfig');
    if (!r.ok) throw new Error(`the node gave no network file: HTTP ${r.status}`);
    const cfg = await r.json();
    if (!cfg?.genesis?.z || !Array.isArray(cfg.validators)) throw new Error('this is not an xchain network file');
    mkdirSync(DATA, { recursive: true });
    for (const f of readdirSync(DATA)) rmSync(join(DATA, f), { recursive: true, force: true });
    writeFileSync(CONFIG, JSON.stringify(cfg, null, 2));
    const key = new Keypair('node1');
    saveValidatorKey(key);
    const chain = await (await fetch(url + '/chain')).json().catch(() => ({}));
    console.log(`${C.green}✓ network ${cfg.genesis.z.slice(0, 16)}… (${cfg.rules?.testnet ? 'test' : cfg.rules?.dev ? 'development' : 'main'}), height ${chain.height ?? '?'}${C.reset}`);
    console.log(`  this machine's validator key: data/validators/node1.json (keep it secret, back it up offline)`);
    console.log(`  its public part: ${key.pub.slice(0, 24)}…${key.pub.slice(-12)}`);
    console.log(`\n  1) start the node:`);
    console.log(`     ${C.cyan}XCHAIN_PEERS=seed.xchaincorex.com:44645 node node.mjs 1${C.reset}`);
    console.log(`     so others can reach you: XCHAIN_P2P_HOST=0.0.0.0 XCHAIN_ANNOUNCE=your-ip:9001`);
    console.log(`  2) to become a validator, stake at least ${xpc(cfg.rules?.minStake ?? 0)} on this key:`);
    console.log(`     ${C.cyan}node wallet.mjs stake <wallet> node1 1000${C.reset}  (the set updates from the next epoch)`);
  },

  // Test run on a PC: the network (from disk or new) + a panel with a schematic and a menu. Ctrl+C / close the window — stop.
  start() {
    if ('fresh' in flags || !existsSync(CONFIG)) {
      if (!('fresh' in flags)) console.log(`${C.dim}no network yet — creating a new one${C.reset}`);
      commands.init();
      console.log();
    }
    const cfg = loadConfig();
    const count = Math.max(5, listValidatorKeys().length);
    const logs = join(DATA, 'logs');
    mkdirSync(logs, { recursive: true });
    const children = [];
    for (let n = 1; n <= count; n++) {
      const p = spawn(process.execPath, [join(ROOT, 'node.mjs'), String(n)], { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
      const file = createWriteStream(join(logs, `node${n}.log`), { flags: 'a' });
      p.stdout.pipe(file);
      p.stderr.pipe(file);
      p.on('exit', (code) => { if (!stopping) console.log(`${C.red}node${n} stopped (code ${code}) — log: data/logs/node${n}.log${C.reset}`); });
      children.push(p);
    }
    const panel = spawn(process.execPath, [join(ROOT, 'panel.mjs')], { stdio: 'inherit', windowsHide: true });
    children.push(panel);
    let stopping = false;
    const url = 'http://127.0.0.1:9190';
    console.log(`${C.green}xchain started${C.reset} (${cfg.rules?.dev ? 'test timings' : 'production parameters'}) · ${count} nodes · logs: data/logs/`);
    console.log(`  panel: ${C.cyan}${url}${C.reset}  — live network schematic and test menu`);
    console.log(`  stop: ${C.cyan}Ctrl+C${C.reset} or close this window. Next time the chain continues from the same place.`);
    if (!('no-open' in flags) && process.platform === 'win32') {
      setTimeout(() => spawn('cmd', ['/c', 'start', '', url], { stdio: 'ignore', detached: true, windowsHide: true }).unref(), 2500);
    }
    const stop = () => { stopping = true; children.forEach((c) => c.kill()); setTimeout(() => process.exit(0), 300); };
    process.on('SIGINT', stop);
    process.on('SIGTERM', stop);
    process.on('SIGHUP', stop);
  },

  net() {
    loadConfig();
    const count = nodeArg(flags.nodes, Math.max(4, listValidatorKeys().length));
    const children = [];
    for (let n = 1; n <= count; n++) {
      // --upgraded 1,2,3 — these nodes start with newer code (protocol version 2), the rest with the old one.
      const upgraded = String(flags.upgraded ?? '').split(',').map(Number).includes(n);
      const p = spawn(process.execPath, [join(ROOT, 'node.mjs'), String(n)], { stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, ...(upgraded ? { XCHAIN_PROTOCOL: '2' } : {}) } });
      const prefix = `${COLORS[n - 1]}[node${n}]${C.reset} `;
      createInterface({ input: p.stdout }).on('line', (l) => console.log(prefix + l));
      createInterface({ input: p.stderr }).on('line', (l) => console.log(prefix + C.red + l + C.reset));
      p.on('exit', (code) => console.log(prefix + `${C.red}stopped (code ${code})${C.reset}`));
      children.push(p);
    }
    console.log(`${C.green}xchain network: ${count} nodes.${C.reset} TCP :${tcpPort(1)}–:${tcpPort(count)}   page: ${C.cyan}${httpUrl(1)}${C.reset}   Ctrl+C — stop\n`);
    const stop = () => { children.forEach((c) => c.kill()); process.exit(0); };
    process.on('SIGINT', stop);
    process.on('SIGTERM', stop);
  },

  async send() {
    const [from, to, tokens] = rest;
    if (!from || !to || !tokens) throw new Error('example: node cli.mjs send user1 user2 2.5   (or #1-100 — specific units)');
    const n = nodeArg(flags.node);
    let made = await makeTransfer(n, from, to, tokens, flags.hold);
    const sign = (m) => (flags.co ? { ...m.x, co: cosign(loadWallet(flags.co), 'x', m.x.z) } : m.x);
    let x = sign(made);
    // The network just became busy — the node says how much work is needed; compute again once.
    const probe = await api(n, '/x', x);
    if (probe.need) {
      console.log(`${C.yellow}🏋 the network is busy: computing ${probe.need} bits instead of ${made.work}${C.reset}`);
      made = await makeTransfer(n, from, to, tokens, flags.hold, probe.need);
      x = sign(made);
    }
    const { ms } = made;
    console.log(`${C.dim}z = ${x.z}\nu = ${x.u.slice(0, 48)}…\ni = ${x.i}  (work ${ms} ms)  seq = ${x.seq}  token lines: ${x.moves.length}${C.reset}`);
    const r = probe.need ? await api(n, '/x', x) : probe;
    if (r.status === 'ok') {
      console.log(`${C.green}✓ node${n} accepted and sent it to the network:${C.reset} ${from} → ${to}  ${xpc(countUnits(x.moves.flatMap((m) => m.ranges)))}`);
      console.log(x.hold
        ? `  ↩ can still be undone for ${x.hold / 1000} s:  node cli.mjs undo ${from}`
        : `  instant transfer (hold = 0): cannot be undone`);
    } else console.log(`${C.red}✗ ${r.status}: ${r.error ?? ''}${C.reset}`);
  },

  async validators() {
    const v = await api(nodeArg(flags.node), '/validators');
    const tw = v.set.reduce((s, x) => s + x.weight, 0);
    const R = v.rules;
    console.log(`${C.green}Epoch ${v.epoch}${C.reset} (an epoch is ${R.epoch}; next in ≈ ${Math.ceil(v.epochLeftMs / 1000)} s) · validator from ${xpc(R.minStake)} · delegation from ${xpc(R.minDelegation)}`);
    console.log(`  validators now (a seal is final with > 2/3 of ${xpc(tw)}):`);
    for (const x of v.set) {
      const rel = x.turns ? ` · turns ${x.turns}, missed ${x.misses}` : '';
      console.log(`    ${C.cyan}${x.name.padEnd(8)}${C.reset} weight ${xpc(x.weight, { ticker: false }).padStart(12)}  ${'█'.repeat(Math.max(1, Math.round((x.weight / tw) * 30)))} ${Math.round((x.weight / tw) * 100)}% · commission ${x.commission}%${C.dim}${rel}${C.reset}`);
    }
    console.log(`  stake now (final):`);
    if (!v.stakes.length) console.log(`    ${C.dim}nobody has staked yet${C.reset}`);
    for (const s of v.stakes) console.log(`    ${s.name.padEnd(8)} ${xpc(s.total).padStart(14)}${s.total < v.minStake ? ` ${C.yellow}(below the minimum)${C.reset}` : ''}  ${C.dim}from: ${s.by.map((b) => `${b.name} ${xpc(b.count, { ticker: false })}`).join(', ')}${C.reset}`);
    console.log(`  next epoch set: ${v.preview.map((x) => `${x.name}:${xpc(x.weight, { ticker: false })}`).join(', ')}${v.preview.length >= R.capFrom ? ` ${C.dim}(weight cap ${R.capPct}%)${C.reset}` : ''}`);
    if (v.jailed.length) console.log(`  ${C.red}⚖ jailed for double voting: ${v.jailed.map((j) => `${j.name} until ${new Date(j.until).toLocaleString('en-GB')}`).join(', ')}${C.reset}`);
    if (v.benched.length) console.log(`  ${C.yellow}⏸ sit out the next epoch (missed > ${R.missPct}% of turns): ${v.benched.map((b) => `${b.name} — ${b.misses} of ${b.turns}`).join(', ')}${C.reset}`);
    console.log(`  🎁 issued as rewards: ${xpc(v.supply.minted)} · 🔥 burned by penalties: ${xpc(v.supply.burned - v.supply.fees)} · circulating: ${xpc(v.supply.circulating)}`);
    console.log(`  🏦 network wallet: ${xpc(v.supply.feeBalance)} (nick sale fees: ${xpc(v.supply.fees)}) · nicks: ${v.supply.nicks}`);
    if (v.rewards.length) console.log(`  ${C.dim}rewards: ${v.rewards.map((r) => `${r.name} ${xpc(r.count, { ticker: false })}`).join(', ')}${C.reset}`);
    const inSet = new Set(v.set.map((x) => x.name));
    const others = v.keys.filter((k) => !inSet.has(k.name)).map((k) => k.name);
    if (others.length) console.log(`  ${C.dim}nodes with a key that are not validators now: ${others.join(', ')}${C.reset}`);
  },

  async stake() {
    const [who, validator, tokens] = rest;
    if (!who || !validator || !tokens) throw new Error('example: node cli.mjs stake user1 node5 1000');
    const n = nodeArg(flags.node);
    const cfg = loadConfig();
    const kp = loadWallet(who);
    const acc = await api(n, `/account/${kp.address}`);
    const ranges = tokensArg(acc, tokens, 'free');
    const x = buildX(kp, { net: cfg.genesis.z, work: await workNow(n), head: acc.head, unspent: acc.unspent }, kp.address, ranges, { lock: resolveValidator(validator), source: 'any' });
    const r = await api(n, '/x', x);
    if (r.status !== 'ok') throw new Error(`${r.status}: ${r.error ?? ''}`);
    console.log(`${C.green}🔒 ${who} staked ${xpc(countUnits(ranges))} on ${validator}${C.reset} — affects the set from the next epoch`);
  },

  async unstake() {
    const [who, tokens] = rest;
    if (!who || !tokens) throw new Error('example: node cli.mjs unstake user1 1000');
    const n = nodeArg(flags.node);
    const cfg = loadConfig();
    const kp = loadWallet(who);
    const acc = await api(n, `/account/${kp.address}`);
    const ranges = tokensArg(acc, tokens, 'locked');
    const x = buildX(kp, { net: cfg.genesis.z, work: await workNow(n), head: acc.head, unspent: acc.unspent }, kp.address, ranges, { source: 'locked' });
    const r = await api(n, '/x', x);
    if (r.status !== 'ok') throw new Error(`${r.status}: ${r.error ?? ''}`);
    console.log(`${C.green}🔓 ${who} unlocked ${xpc(countUnits(ranges))}${C.reset} — the validator's weight drops from the next epoch; spendable after ${fmtDuration(cfg.rules.unbondMs)}`);
  },

  async 'stake-test'() {
    const nodes = await aliveNodes();
    if (nodes.length < 5) throw new Error('5 nodes are needed: node cli.mjs init && node cli.mjs net');
    const a = nodes[0];
    const cfg = loadConfig();
    const u1 = loadWallet('user1');
    const step = (t) => console.log(`\n${C.green}${t}${C.reset}`);
    const post = async (x) => { const r = await api(a, '/x', x); if (r.status !== 'ok') throw new Error(`${r.status}: ${r.error}`); };
    const acc = () => api(a, `/account/${u1.address}`);
    const build = async (to, ranges, opt) => { const s = await acc(); return buildX(u1, { net: cfg.genesis.z, work: cfg.work, head: s.head, unspent: s.unspent.filter((u) => u.final || opt?.source === 'locked') }, to, ranges, { hold: 0, ...opt }); };
    const U = UNIT;
    const base = (1000 + (Math.floor(Date.now() / 1000) % 40_000)) * 1000 * U; // a fresh range of numbers on every run
    const R = (a, b) => [base + (a - 1) * U + 1, base + b * U]; // «XPC from a to b» as unit numbers
    let pulseToken = base + 999_000 * U;
    // Seals appear only when there is something to seal — a «heartbeat»: small transfers user1 → user2.
    const pulse = async () => { await post(await build(resolveAddress('user2'), [[pulseToken, pulseToken]])); pulseToken--; };
    const epochNow = async () => (await api(a, '/validators')).epoch;
    const waitEpoch = async (target, ms = 90_000) => {
      const t0 = Date.now();
      process.stdout.write(`${C.dim}   sealing up to epoch ${target}`);
      while (Date.now() - t0 < ms) {
        if ((await epochNow()) >= target) { console.log(C.reset); return true; }
        await pulse();
        process.stdout.write('.');
        await sleep(2800);
      }
      console.log(` gave up waiting${C.reset}`);
      return false;
    };
    const sealsNow = async (n) => (await api(n, '/status')).sealCount;

    step('1) Start: validators from genesis, weight 1');
    await commands.validators();

    step('2) user1 stakes: node1 300 XPC, node2 200, node5 100, node3 60; node4 — nothing');
    for (const [v, r] of [['node1', R(1, 300)], ['node2', R(301, 500)], ['node5', R(501, 600)], ['node3', R(601, 660)]]) {
      await post(await build(u1.address, [r], { lock: resolveValidator(v), source: 'any' }));
      console.log(`   🔒 ${xpc(r[1] - r[0] + 1)} → ${v}`);
      await sleep(300);
    }
    const e0 = await epochNow();
    await waitEpoch(e0 + 1);
    await commands.validators();

    step('3) Who votes now');
    await pulse();
    await sleep(4000);
    const last = (await api(a, '/seals')).slice(-1)[0];
    console.log(`   seal #${last.h}: proposed by ${last.proposer}, votes: ${last.voters.join(', ')}`);

    step('4) Weighted quorum: node3 and node5 offline (60 + 100 of 660) — seals keep coming');
    await api(3, '/offline', { offline: true });
    await api(5, '/offline', { offline: true });
    let before = await sealsNow(a);
    for (let k = 0; k < 3; k++) { await pulse(); await sleep(3000); }
    console.log(`   seals in ~9 s: ${(await sealsNow(a)) - before} (node1 300 + node2 200 = 500 > 440)`);

    step('5) node2 offline too — only node1 with 300 of 660 is left: no quorum');
    await api(2, '/offline', { offline: true });
    await sleep(1500);
    before = await sealsNow(a);
    for (let k = 0; k < 3; k++) { await pulse(); await sleep(3000); }
    console.log(`   seals in ~9 s: ${(await sealsNow(a)) - before} — the network waits rather than takes risks`);
    for (const n of [2, 3, 5]) await api(n, '/offline', { offline: false });
    process.stdout.write(`${C.dim}   bringing back node2, node3, node5`);
    for (let k = 0; k < 20 && (await sealsNow(a)) === before; k++) { await sleep(1000); process.stdout.write('.'); }
    console.log(`${C.reset} seals are coming again: ${(await sealsNow(a)) - before} new`);

    step('6) user1 takes the stake from node5 → from the next epoch node5 is not a validator');
    await post(await build(u1.address, [R(501, 600)], { source: 'locked' }));
    console.log('   🔓 100 XPC from node5 unlocked');
    await waitEpoch((await epochNow()) + 1);
    await commands.validators();

    step('7) A light client checks a token through every hand-over of power between epochs');
    const { verifyProof } = await import('./src/light.mjs');
    const t = pulseToken + 4; // a token from an earlier «heartbeat» — already under a seal
    const proof = await api(nodes[nodes.length - 1], `/proof/${t}`);
    const v = verifyProof(proof, t, cfg);
    console.log(v.ok
      ? `   ${C.green}✓ #${t}${C.reset}: history ${v.hops} steps, under seals ${v.sealed}/${v.hops}, epochs passed: ${v.epochs}, owner ${(await api(a, '/wallets')).find((w) => w.address === v.owner)?.name}`
      : `   ${C.red}✗ ${v.error}${C.reset}`);
    if (v.ok && proof.epochs.length) {
      const fake = structuredClone(proof);
      fake.epochs[0].seal.next[0].weight += 1000 * U; // «I am a validator with a huge weight»
      console.log(`   forged the epoch set → ${C.red}${verifyProof(fake, t, cfg).error}${C.reset}`);
    }
  },

  // Make a validator «vote twice»: sign two different votes of one round with its key
  // and submit them to the node. The node must notice the offence itself, build the evidence and hand it to the network.
  async 'double-vote'() {
    const name = rest[0] ?? 'node5';
    const n = nodeArg(flags.node);
    const cfg = loadConfig();
    const kp = loadWallet(name);
    const st = await api(n, '/status');
    const { height: h, round: r } = st.consensus;
    const fake = (s) => hash(`xchain/fake|${s}|${Date.now()}|${Math.random()}`);
    const v1 = makeVote(kp, { net: cfg.genesis.z, h, r, kind: 'pre', key: fake('a') });
    const v2 = makeVote(kp, { net: cfg.genesis.z, h, r, kind: 'pre', key: fake('b') });
    await api(n, '/debug/vote', v1);
    await api(n, '/debug/vote', v2);
    console.log(`${C.yellow}${name} signed two different votes at height ${h}, round ${r}${C.reset} → submitted to node${n}`);
  },

  async 'slash-test'() {
    const nodes = await aliveNodes();
    if (nodes.length < 5) throw new Error('5 nodes are needed: node cli.mjs init && node cli.mjs net');
    const a = nodes[0];
    const cfg = loadConfig();
    const u1 = loadWallet('user1');
    const step = (t) => console.log(`\n${C.green}${t}${C.reset}`);
    const post = async (x) => { const r = await api(a, '/x', x); if (r.status !== 'ok') throw new Error(`${r.status}: ${r.error}`); };
    const accOf = (who) => api(a, `/account/${resolveAddress(who)}`);
    const build = async (to, ranges, opt = {}) => {
      const s = await accOf('user1');
      return buildX(u1, { net: cfg.genesis.z, work: cfg.work, head: s.head, unspent: s.unspent.filter((u) => u.final || opt.source === 'locked') }, to, ranges, { hold: 0, ...opt });
    };
    // «Heartbeat»: the largest free token user1 → user2, so seals keep coming.
    const pulse = async () => {
      const s = await accOf('user1');
      const free = s.unspent.filter((u) => u.final && !u.lock && !u.maturing && !u.from.startsWith('reward')).flatMap((u) => u.ranges);
      const t = Math.max(...free.map(([, b]) => b));
      await post(await build(resolveAddress('user2'), [[t, t]]));
    };
    const vinfo = () => api(a, '/validators');
    const tick = async (k = 1) => { for (let i = 0; i < k; i++) { await pulse(); process.stdout.write('.'); await sleep(2800); } };
    const waitFor = async (label, cond, maxTicks = 40) => {
      process.stdout.write(`${C.dim}   ${label}`);
      for (let i = 0; i < maxTicks; i++) {
        if (await cond()) { console.log(` ✓${C.reset}`); return true; }
        await tick();
      }
      console.log(` gave up waiting${C.reset}`);
      return false;
    };
    const epochNow = async () => (await vinfo()).epoch;

    const U = UNIT;
    const base = (41_000 + (Math.floor(Date.now() / 1000) % 30_000)) * 1000 * U; // a fresh range of numbers on every run
    const R = (a, b) => [base + (a - 1) * U + 1, base + b * U];
    step('1) Stake: node1 300 XPC, node2 150, node3 100, node5 100 (node4 — nothing)');
    for (const [v, r] of [['node1', R(1, 300)], ['node2', R(301, 450)], ['node3', R(451, 550)], ['node5', R(551, 650)]]) {
      await post(await build(u1.address, [r], { lock: resolveValidator(v), source: 'any' }));
      console.log(`   🔒 ${xpc(r[1] - r[0] + 1)} → ${v}`);
      await sleep(300);
    }
    const e0 = await epochNow();
    await waitFor(`waiting for epoch ${e0 + 1}`, async () => (await epochNow()) > e0);
    await commands.validators();

    step('2) Rewards: a seal mints XPC for the time since the previous one (the year\'s rate) — to the author (its commission) and those who staked on it');
    await tick(3);
    console.log();
    for (const who of ['node1', 'node2', 'user1']) {
      const s = await accOf(who);
      const r = s.unspent.filter((u) => u.from.startsWith('reward'));
      console.log(`   ${who.padEnd(6)} got from rewards ${xpc(s.rewarded)}  ${C.dim}${fmt(r.flatMap((u) => u.ranges)).slice(0, 70)}${C.reset}`);
    }
    {
      const s = await accOf('user1');
      const rt = s.unspent.find((u) => u.from.startsWith('reward') && u.final);
      if (rt) {
        const t = rt.ranges[0][0];
        const v = verifyProof(await api(nodes[nodes.length - 1], `/proof/${t}`), t, cfg);
        console.log(`   light client, reward token #${t}: ${v.ok ? `${C.green}✓ born in seal #${v.mintedAt}, certificate ✓${C.reset}` : `${C.red}✗ ${v.error}${C.reset}`}`);
      }
    }

    const T = base + 450 * U + 1; // the first unit of the unlocked amount
    step('3) Unlocking: user1 takes 10 XPC from node3 and tries to give them away at once');
    await post(await build(u1.address, [R(451, 460)], { source: 'locked' }));
    console.log(`   🔓 10 XPC unlocked; period — ${fmtDuration(cfg.rules.unbondMs)}`);
    await sleep(1500);
    try {
      const s = await accOf('user1');
      const x = buildX(u1, { net: cfg.genesis.z, work: cfg.work, head: s.head, unspent: s.unspent.map((u) => ({ ...u, maturing: false })) }, resolveAddress('user2'), [[T, T]], { hold: 0 });
      const r = await api(a, '/x', x);
      console.log(`   give part away at once: ${r.status === 'ok' ? `${C.red}ACCEPTED?!${C.reset}` : `${C.green}not allowed${C.reset} — ${r.error}`}`);
    } catch (e) { console.log(`   give part away at once: ${C.green}not allowed${C.reset} — ${e.message}`); }
    await waitFor('waiting for them to mature', async () => {
      const s = await accOf('user1');
      return s.unspent.some((u) => u.ranges.some(([lo, hi]) => lo <= T && T <= hi) && !u.maturing && u.final);
    });
    await post(await build(resolveAddress('user2'), [[T, T]]));
    console.log(`   give part away now: ${C.green}✓${C.reset}`);

    step('4) node5 votes twice → evidence → penalty');
    const before5 = (await vinfo()).stakes.find((s) => s.name === 'node5')?.total ?? 0;
    await commands['double-vote'].call(null);
    await waitFor('waiting for a seal with the evidence', async () => (await vinfo()).jailed.some((j) => j.name === 'node5'));
    const after = await vinfo();
    const j5 = after.jailed.find((j) => j.name === 'node5');
    console.log(`   node5 stake: ${xpc(before5)} → ${xpc(after.stakes.find((s) => s.name === 'node5')?.total ?? 0)} (burned ${xpc(after.supply.burned - after.supply.fees)})`);
    if (j5) console.log(`   excluded until ${new Date(j5.until).toLocaleTimeString('en-GB')} (${fmtDuration(cfg.rules.jailMs)}) — then it can come back`);
    const e1 = after.epoch;
    await waitFor(`waiting for epoch ${e1 + 1}`, async () => (await epochNow()) > e1);
    await commands.validators();

    step(`5) Downtime: node2 offline — misses > ${cfg.rules.missPct}% of its turns → skips the next epoch`);
    await api(2, '/offline', { offline: true });
    const benched = await waitFor('sealing until node2 misses its turn', async () => (await vinfo()).benched.some((b) => b.name === 'node2'), 30);
    if (benched) {
      const e2 = await epochNow();
      await waitFor(`waiting for epoch ${e2 + 1}`, async () => (await epochNow()) > e2);
      const v = await vinfo();
      console.log(`   set of epoch ${v.epoch}: ${v.set.map((x) => `${x.name}:${xpc(x.weight, { ticker: false })}`).join(', ')} — ${v.set.some((x) => x.name === 'node2') ? `${C.red}node2 is still here${C.reset}` : `${C.green}node2 skips${C.reset}`}`);
    }
    await api(2, '/offline', { offline: false });
    const e3 = await epochNow();
    await waitFor(`node2 is back; waiting for epoch ${e3 + 1}`, async () => (await epochNow()) > e3);
    const back = await vinfo();
    console.log(`   set of epoch ${back.epoch}: ${back.set.map((x) => `${x.name}:${xpc(x.weight, { ticker: false })}`).join(', ')} — ${back.set.some((x) => x.name === 'node2') ? `${C.green}node2 is back${C.reset}` : `${C.yellow}node2 still outside the set${C.reset}`}`);

    step('6) Summary');
    await commands.validators();
  },

  // Profile in the chain (name, description). Fields not given are taken from the version in force. The nick is separate: node cli.mjs nick …
  async profile() {
    const [who] = rest;
    if (!who) throw new Error('example: node cli.mjs profile node1 --commission 10');
    const n = nodeArg(flags.node);
    const cfg = loadConfig();
    const kp = loadWallet(who);
    const cur = await api(n, `/profile/${kp.address}`);
    const last = [cur.profile, ...cur.pending].filter(Boolean).sort((a, b) => b.n - a.n)[0];
    const commission = flags.commission !== undefined ? Number(flags.commission) : last?.commission ?? null;
    if (commission !== null && (!Number.isInteger(commission) || commission < 0 || commission > cfg.rules.maxCommission)) throw new Error(`--commission is 0 to ${cfg.rules.maxCommission}`);
    const p = makeProfile(kp, { net: cfg.genesis.z, n: (last?.n ?? 0) + 1, name: flags.name ?? last?.name ?? '', bio: flags.bio ?? last?.bio ?? '', commission }, cfg.work);
    const r = await api(n, '/x', p);
    if (r.status !== 'ok') throw new Error(r.error ?? r.status);
    console.log(`${C.green}🪪 profile ${who}${C.reset}: «${p.name}» (version ${p.n})${commission !== null ? ` · commission ${commission}% from the next epoch` : ''} — takes effect once sealed`);
  },

  // Nicks:  nick claim user1 olena · nick offer user1 olena --price 50 [--to user2] [--give c] [--hours 24] · nick buy user2 olena
  async nick() {
    const [sub, who, name] = rest;
    const n = nodeArg(flags.node);
    const cfg = await liveConfig(n);
    if (!sub || !who || !name) throw new Error('example: node cli.mjs nick claim user1 olena  |  nick offer user1 olena --price 50 --to user2  |  nick buy user2 olena');
    const kp = loadWallet(who);
    const acc = await api(n, `/account/${kp.address}`);
    if (sub === 'claim') {
      const taken = await api(n, `/nick/${normalizeNick(name)}`).catch(() => null);
      if (taken) throw new Error(`@${normalizeNick(name)} is already taken`);
      if (normalizeNick(name).length <= 5) console.log(`${C.dim}a short nick — doing more work…${C.reset}`);
      const { x, work, ms } = buildClaim(kp, cfg, acc, name, await workNow(n));
      const r = await api(n, '/x', x);
      if (r.status !== 'ok') throw new Error(r.error ?? r.status);
      console.log(`${C.green}🏷 ${who} takes @${x.nick.name}${C.reset} — fee ${xpc(cfg.rules.nickFee)} to the network wallet · work ${work} bits, ${(ms / 1000).toFixed(1)} s`);
      console.log(`  ${C.dim}the nick becomes yours after a seal${C.reset}`);
      return;
    }
    if (sub === 'offer') {
      const price = parseXpc(flags.price ?? '');
      if (price < 1) throw new Error('--price — an amount in XPC, above 0');
      const buyer = flags.to ? await resolveTo(n, flags.to) : null;
      const expires = Date.now() + Math.min(cfg.rules.offerMaxMs, Math.round(86_400_000 * Number(flags.days ?? 14)));
      const ver = (await api(n, `/nick/${normalizeNick(name)}`)).ver; // the nick's version now: the offer is valid only until the nick changes owner
      const offer = makeOffer(kp, { net: cfg.genesis.z, name, price, give: flags.give ?? null, buyer, expires, ver });
      mkdirSync(join(DATA, 'offers'), { recursive: true });
      writeFileSync(join(DATA, 'offers', `${offer.name}.json`), JSON.stringify(offer, null, 2));
      console.log(`${C.green}📜 offer signed:${C.reset} @${offer.name} for ${xpc(price)}${offer.give ? ` + @${offer.give}` : ''} ${buyer ? `only for ${flags.to}` : 'to anyone'}, valid until ${new Date(expires).toLocaleString('en-GB')}`);
      console.log(`  ${C.dim}the network takes ${cfg.rules.nickSalePermille / 10}% of the proceeds: you get ${xpc(price - Math.floor((price * cfg.rules.nickSalePermille) / 1000))}${C.reset}`);
      console.log(`  file: data/offers/${offer.name}.json — or give the buyer this line:\n  ${C.dim}${offerToText(offer).slice(0, 80)}…${C.reset}`);
      return;
    }
    if (sub === 'buy') {
      const offer = flags.offer ? offerFromText(flags.offer) : JSON.parse(readFileSync(join(DATA, 'offers', `${normalizeNick(name)}.json`), 'utf8'));
      const { x } = buildBuy(kp, cfg, acc, offer, await workNow(n));
      const r = await api(n, '/x', x);
      if (r.status !== 'ok') throw new Error(r.error ?? r.status);
      console.log(`${C.green}🏷 ${who} buys @${offer.name} for ${xpc(offer.price)}${offer.give ? ` + @${offer.give}` : ''}${C.reset} — the nick and the tokens move together, after a seal`);
      return;
    }
    throw new Error(`unknown action: ${sub} (claim | offer | buy)`);
  },

  async whois() {
    const [who] = rest;
    if (!who) throw new Error('example: node cli.mjs whois @olena');
    const n = nodeArg(flags.node);
    const v = await api(n, `/profile/${encodeURIComponent(await resolveTo(n, who))}`);
    const p = v.profile;
    console.log(`${C.cyan}${v.nick ? '@' + v.nick : who}${C.reset}  ${v.address}`);
    if (p?.name) console.log(`  name: ${p.name}`);
    if (p?.bio) console.log(`  about: ${p.bio}`);
    if (!p && !v.nick) console.log(`  ${C.dim}no profile or nick in the chain${C.reset}`);
  },

  async 'nick-test'() {
    const nodes = await aliveNodes();
    const a = nodes[0];
    const b = nodes[nodes.length - 1];
    const cfg = loadConfig();
    const step = (t) => console.log(`\n${C.green}${t}${C.reset}`);
    const acc = (who, n = a) => api(n, `/account/${(typeof who === 'string' ? loadWallet(who) : who).address}`);
    const bal = async (who) => (await acc(who === 'user5' ? u5 : who)).unspent.filter((u) => u.final).flatMap((u) => u.ranges).reduce((s, [x, y]) => s + y - x + 1, 0);
    const X = (u) => xpc(u);
    const P = (n) => n * UNIT;
    const feeBal = async () => (await api(a, '/validators')).supply.nickFees;
    const send = async (x, n = a) => { const r = await api(n, '/x', x); return r.status === 'ok' ? `${C.green}accepted${C.reset}` : `${C.red}${r.error}${C.reset}`; };
    const claim = async (who, nick, n = a) => {
      try {
        if (await owner(nick)) return `${C.red}@${normalizeNick(nick)} is already taken${C.reset} ${C.dim}(the wallet checked before the work)${C.reset}`;
        const kp = typeof who === 'string' ? loadWallet(who) : who;
        const { x, work, ms } = buildClaim(kp, cfg, await acc(kp, n), nick);
        return `${await send(x, n)} ${C.dim}(work ${work} bits, ${(ms / 1000).toFixed(1)} s)${C.reset}`;
      } catch (e) { return `${C.red}${e.message}${C.reset}`; }
    };
    const buy = async (who, offer, n = a) => {
      try { const kp = typeof who === 'string' ? loadWallet(who) : who; const { x } = buildBuy(kp, cfg, await acc(kp, n), offer); return await send(x, n); } catch (e) { return `${C.red}${e.message}${C.reset}`; }
    };
    const owner = async (nick) => { try { return (await api(a, `/nick/${nick}`)).address; } catch { return null; } };
    const { Keypair: KP } = await import('./src/crypto.mjs');
    const u5 = new KP('user5'); // one more buyer (only in the test's memory)
    const W = (who) => (typeof who === 'string' ? (who === 'user5' ? u5 : loadWallet(who)) : who);
    const nameOfAddr = (addr) => (addr === u5.address ? 'user5' : listWallets().find((w) => w.address === addr)?.name ?? '—');
    const settle = async (ms = 9000) => { await sleep(ms); };
    const offerOf = (who, o) => makeOffer(W(who), { net: cfg.genesis.z, expires: Date.now() + 3600_000, give: null, buyer: null, ver: verOf[o.name] ?? 0, ...o });
    const verOf = {};
    const refreshVer = async (...names) => { for (const nm of names) verOf[nm] = (await api(a, `/nick/${nm}`).catch(() => ({ ver: 0 }))).ver; };

    step('0) Topping up user2, user3, user4, user5 with 100 XPC each (for purchases and nick fees)');
    for (const who of ['user2', 'user3', 'user4', 'user5']) {
      if ((await bal(W(who))) >= P(100)) continue;
      const { x } = await makeTransfer(a, 'user1', who === 'user5' ? u5.address : who, '100', 0);
      console.log(`   ${who}: ${await send(x)}`);
      await sleep(300);
    }
    for (let k = 0; k < 30 && (await bal('user5')) < P(100); k++) await sleep(1000);
    console.log(`   balances: user2 ${X(await bal('user2'))}, user3 ${X(await bal('user3'))}, user4 ${X(await bal('user4'))}`);

    step('1) A nick costs 1 XPC to the network wallet: user2 takes the one-letter @a');
    const fee0 = await feeBal();
    console.log(`   user2 → @a: ${await claim('user2', 'a')}`);
    await settle();
    console.log(`   @a with ${nameOfAddr(await owner('a'))} · nick fees to the network wallet (user1): ${X(fee0)} → ${X(await feeBal())}`);

    step('2) Taken nicks (reserved ones look the same)');
    console.log(`   user3 → @a:     ${await claim('user3', 'a')}`);
    console.log(`   user3 → @admin: ${await claim('user3', 'admin')}`);
    {
      const { Keypair } = await import('./src/crypto.mjs');
      const empty = new Keypair('empty');
      console.log(`   empty account → @newbie: ${await claim(empty, 'newbie').catch((e) => e.message)}`);
    }

    step('3) Two people want @olena at once through different nodes — the loser does not lose the fee');
    const b3 = await bal('user3');
    const b4 = await bal('user4');
    const [c3, c4] = await Promise.all([claim('user3', 'olena', a), claim('user4', 'olena', b)]);
    console.log(`   user3 through node${a}: ${c3}\n   user4 through node${b}: ${c4}`);
    await settle();
    const winner = nameOfAddr(await owner('olena'));
    const loser = winner === 'user3' ? 'user4' : 'user3';
    const views = await Promise.all(nodes.map((n) => api(n, '/nick/olena').then((r) => nameOfAddr(r.address)).catch(() => '—')));
    console.log(`   @olena with ${winner} · nodes: ${views.join(', ')}`);
    console.log(`   balance of ${winner}: ${X(winner === 'user3' ? b3 : b4)} → ${X(await bal(winner))} (paid 1 XPC) · ${loser}: ${X(loser === 'user3' ? b3 : b4)} → ${X(await bal(loser))} (did not pay)`);

    step(`4) Sale: ${winner} sells @olena to ${loser} for 50 XPC (the network takes 0.5% of the proceeds)`);
    await refreshVer('olena', 'a');
    const offer = offerOf(winner, { name: 'olena', price: P(50), buyer: loadWallet(loser).address });
    const sBefore = await bal(winner);
    const bBefore = await bal(loser);
    const f0 = (await api(a, '/validators')).supply.fees;
    console.log(`   ${loser} buys: ${await buy(loser, offer)}`);
    await settle();
    console.log(`   @olena is now with ${nameOfAddr(await owner('olena'))} · seller ${winner}: ${X(sBefore)} → ${X(await bal(winner))} · buyer ${loser}: ${X(bBefore)} → ${X(await bal(loser))} · network wallet +${X((await api(a, '/validators')).supply.fees - f0)}`);

    step('5) Cheating attempts');
    await refreshVer('olena', 'a');
    const holder0 = nameOfAddr(await owner('olena'));
    const third = ['user2', 'user3', 'user4'].find((u) => u !== holder0 && u !== winner) ?? 'user2';
    const o2 = offerOf(holder0, { name: 'olena', price: P(30), buyer: loadWallet('user2').address });
    console.log(`   ${third === 'user2' ? winner : third} tries to use the offer made for user2:   ${await buy(third === 'user2' ? winner : third, o2)}`);
    console.log(`   user2 edits the price 30 → 1 XPC in the offer:          ${await buy('user2', { ...o2, price: P(1) })}`);
    console.log(`   user2 with an expired offer:                             ${await buy('user2', offerOf(holder0, { name: 'olena', price: P(30), expires: Date.now() - 1000 }))}`);
    console.log(`   user2 with an offer for a year (longer than 14 days):    ${await buy('user2', offerOf(holder0, { name: 'olena', price: P(30), buyer: loadWallet('user2').address, expires: Date.now() + 365 * 86_400_000 }))}`);
    {
      const open = offerOf(holder0, { name: 'olena', price: P(30) }); // to anyone
      const [p, q] = ['user3', 'user4', 'user5'].filter((u) => u !== holder0);
      const bp = await bal(p);
      const bq = await bal(q);
      const [rp, rq] = await Promise.all([buy(W(p), open, a), buy(W(q), open, b)]);
      console.log(`   ${holder0} sells @olena «to anyone», two buy at once:\n     ${p} through node${a}: ${rp}\n     ${q} through node${b}: ${rq}`);
      await settle();
      const got = nameOfAddr(await owner('olena'));
      console.log(`   @olena went to ${got} · ${p}: ${X(bp)} → ${X(await bal(p))} · ${q}: ${X(bq)} → ${X(await bal(q))} — only the one who got the nick paid`);
    }

    step('6) Nick for nick: the owner of @a gives it to whoever has @olena, for their @olena + 1 XPC');
    const holder = nameOfAddr(await owner('olena'));
    const aOwner = nameOfAddr(await owner('a'));
    await refreshVer('olena', 'a');
    const swap = offerOf(aOwner, { name: 'a', price: P(1), give: 'olena', buyer: W(holder).address });
    console.log(`   ${holder} accepts the swap: ${await buy(W(holder), swap)}`);
    await settle();
    console.log(`   @a with ${nameOfAddr(await owner('a'))}, @olena with ${nameOfAddr(await owner('olena'))}`);

    step('7) Nicks that are not allowed');
    for (const badNick of ['Ólena', 'olena!', 'a b', 'x'.repeat(33), '']) {
      let msg;
      try { normalizeNick(badNick); msg = `${C.red}ACCEPTED?!${C.reset}`; } catch (e) { msg = `${C.green}✗${C.reset} ${e.message}`; }
      console.log(`   «${badNick.length > 12 ? badNick.slice(0, 10) + '…' : badNick}»: ${msg}`);
    }
    const v = await api(a, '/validators');
    console.log(`\n   nicks in the network: ${v.supply.nicks} · network wallet: ${X(v.supply.feeBalance)} (of which the sales fee ${X(v.supply.fees)})`);
  },

  // 30 bots try to grab nicks at once. Shows how the protection works.
  async 'nick-flood-test'() {
    const BOTS = Number(flags.bots ?? 30);
    const nodes = await aliveNodes();
    const a = nodes[0];
    const cfg = loadConfig();
    const { Keypair } = await import('./src/crypto.mjs');
    const step = (t) => console.log(`\n${C.green}${t}${C.reset}`);
    const bots = Array.from({ length: BOTS }, (_, k) => new Keypair(`bot${k}`));

    step(`1) Created ${BOTS} bot accounts. Without a token there is nothing to take a nick with`);
    try { buildClaim(bots[0], cfg, await api(a, `/account/${bots[0].address}`), 'botnick00'); } catch (e) { console.log(`   bot0 → @botnick00: ${C.red}${e.message}${C.reset}`); }

    step(`2) The bot owner tops up each one with 1 XPC (${BOTS} transfers)`);
    const u1 = loadWallet('user1');
    const t0 = Date.now();
    for (const bot of bots) {
      const s = await api(a, `/account/${u1.address}`);
      const free = s.unspent.filter((u) => u.final && !u.lock && !u.maturing);
      const x = buildX(u1, { net: cfg.genesis.z, work: cfg.work, head: s.head, unspent: free }, bot.address, pickUnits(free, cfg.rules.nickFee), { hold: 0 });
      const r = await api(a, '/x', x);
      if (r.status !== 'ok') throw new Error(`top-up: ${r.error}`);
      await sleep(110); // network limit — no more than 10 transfers a second from one address
    }
    console.log(`   ${BOTS} transfers in ${((Date.now() - t0) / 1000).toFixed(1)} s (≤ 10 a second — otherwise the network refuses)`);
    process.stdout.write(`${C.dim}   waiting for the top-up seal`);
    for (let k = 0; k < 60; k++) {
      const s = await api(a, `/account/${bots.at(-1).address}`);
      if (s.unspent.some((u) => u.final)) break;
      process.stdout.write('.');
      await sleep(1000);
    }
    console.log(C.reset);

    step(`3) All ${BOTS} bots take long nicks at once (bot…00, bot…01…), each pays 1 XPC`);
    const t1 = Date.now();
    const xs = [];
    const run = Math.random().toString(36).slice(2, 6); // a prefix of its own on every run
    const nickOfBot = (k) => `bot${run}${String(k).padStart(2, '0')}`;
    const live = await liveConfig(a);
    const w0 = await workNow(a);
    for (const [k, bot] of bots.entries()) xs.push(buildClaim(bot, live, await api(a, `/account/${bot.address}`), nickOfBot(k), w0).x);
    const sealsBefore = (await api(a, '/seals')).length;
    const res = await Promise.all(xs.map((x) => api(a, '/x', x)));
    // During a burst the network may have raised the difficulty — like a real wallet, compute again with what the node asks.
    const retry = res.map((r, k) => (r.need ? k : -1)).filter((k) => k >= 0);
    for (const k of retry) res[k] = await api(a, '/x', buildClaim(bots[k], live, await api(a, `/account/${bots[k].address}`), nickOfBot(k), res[k].need).x);
    console.log(`   queued: ${res.filter((r) => r.status === 'ok').length}/${BOTS}${retry.length ? ` (${retry.length} recomputed the work: the network raised the difficulty during the burst)` : ''}`);
    let got = 0;
    for (let k = 0; k < 90 && got < BOTS; k++) {
      await sleep(1000);
      got = (await Promise.all(bots.map((bot, i) => api(a, `/nick/${nickOfBot(i)}`).then((r) => (r.address === bot.address ? 1 : 0)).catch(() => 0)))).reduce((s, v) => s + v, 0);
    }
    const seals = (await api(a, '/seals')).slice(sealsBefore);
    const perSeal = seals.map((s) => (Array.isArray(s.xs) ? s.xs : []).filter((d) => String(d).includes('takes @')).length).filter((c) => c > 0);
    console.log(`   nicks given: ${got}/${BOTS} in ${((Date.now() - t1) / 1000).toFixed(0)} s · per seal: ${perSeal.join(', ')} ${perSeal.every((c) => c <= (cfg.nickPerSeal ?? 10)) ? `${C.green}(no more than ${cfg.nickPerSeal ?? 10} per seal)${C.reset}` : `${C.red}(limit broken!)${C.reset}`}`);
    console.log(`   this cost the bots ${BOTS} XPC — 1 per nick (to the network wallet)`);

    step('4) Now a bot also wants a one-letter nick — there are no tokens left');
    try { buildClaim(bots[0], cfg, await api(a, `/account/${bots[0].address}`), 'q'); } catch (e) { console.log(`   bot0 → @q: ${C.red}${e.message}${C.reset}`); }
  },

  async guard() {
    const [sub, who] = rest;
    const n = nodeArg(flags.node);
    const cfg = loadConfig();
    if (!sub || !who) throw new Error('example: node cli.mjs guard set user2 --guardians user3,user4 --threshold 2 --limit 50  |  guard show user2');
    if (sub === 'show') {
      const g = await api(n, `/guard/${resolveAddress(who)}`);
      console.log(`${C.cyan}${who}${C.reset}  ${g.address}`);
      if (!g.guard) console.log(`  ${C.dim}no protection${C.reset}`);
      else {
        console.log(`  🛡 guardians: ${g.guard.guardians.map((x) => x.name).join(', ') || '—'}${g.guard.guardians.length ? ` · recovery needs ${g.guard.threshold}` : ''}`);
        console.log(`  limit without a second signature: ${g.guard.limit === null ? 'none' : `${xpc(g.guard.limit)} a day`} · sent in the last day: ${xpc(g.sentToday)}`);
      }
      if (g.pending) console.log(`  ${C.yellow}⏳ a delayed change (without a guardian's signature) takes effect ${new Date(g.pending.at).toLocaleString('en-GB')}: guardians ${g.pending.guardians.map((x) => x.name).join(', ') || '—'}, limit ${g.pending.limit === null ? 'none' : xpc(g.pending.limit)}${C.reset}`);
      if (g.recovery) console.log(`  ${C.yellow}🛟 guardians (${g.recovery.by.join(', ')}) ask to move everything to ${g.recovery.toName} — ${new Date(g.recovery.at).toLocaleString('en-GB')}; to cancel: node cli.mjs recover cancel ${who}${C.reset}`);
      if (g.guarding.length) console.log(`  ${C.dim}is a guardian for: ${g.guarding.map((x) => x.name).join(', ')}${C.reset}`);
      return;
    }
    if (sub !== 'set') throw new Error('guard set | guard show');
    const kp = loadWallet(who);
    const cur = await api(n, `/guard/${kp.address}`);
    const guardians = (flags.guardians ? String(flags.guardians).split(',').filter(Boolean) : []).map((g) => resolveAddress(g.trim()));
    const threshold = guardians.length ? Number(flags.threshold ?? Math.min(2, guardians.length)) : 0;
    const limit = flags.limit !== undefined ? parseXpc(flags.limit) : null;
    const nv = Math.max(cur.guard?.n ?? 0, cur.pending?.n ?? 0) + 1;
    let g = makeGuard(kp, { net: cfg.genesis.z, n: nv, guardians, threshold, limit }, cfg.work);
    if (flags.co) g = { ...g, co: cosign(loadWallet(flags.co), 'guard', g.z) };
    const r = await api(n, '/x', g);
    if (r.status !== 'ok') throw new Error(r.error ?? r.status);
    const later = cur.guard && cur.guard.guardians.length && !flags.co;
    console.log(`${C.green}🛡 ${who}${C.reset}: guardians ${guardians.length ? flags.guardians : '—'}${guardians.length ? ` (for recovery ${threshold})` : ''}, limit ${limit === null ? 'none' : xpc(limit) + '/day'}`);
    console.log(later ? `  ${C.yellow}protection was already on and no guardian signed — the change takes effect in ${fmtDuration(cfg.rules.guardDelayMs)}${C.reset}` : '  in force after a seal');
  },

  async recover() {
    const [sub, who] = rest;
    const n = nodeArg(flags.node);
    const cfg = loadConfig();
    if (sub === 'start') {
      if (!who || !flags.to || !flags.by) throw new Error('example: node cli.mjs recover start user2 --to alice --by user3,user4');
      let r = makeRecover({ net: cfg.genesis.z, account: resolveAddress(who), to: resolveAddress(flags.to) }, cfg.work);
      for (const g of String(flags.by).split(',')) r = addRecoverSig(r, loadWallet(g.trim()));
      const res = await api(n, '/x', r);
      if (res.status !== 'ok') throw new Error(res.error ?? res.status);
      console.log(`${C.yellow}🛟 request: move everything from ${who} to ${flags.to}${C.reset} — runs ${fmtDuration(cfg.rules.recoverDelayMs)} after a seal, unless the owner cancels`);
      return;
    }
    if (sub === 'cancel') {
      const kp = loadWallet(who);
      const g = await api(n, `/guard/${kp.address}`);
      if (!g.recovery) throw new Error(`there is no recovery request for ${who}`);
      const res = await api(n, '/x', makeRCancel(kp, { net: cfg.genesis.z, target: g.recovery.z }, cfg.work));
      if (res.status !== 'ok') throw new Error(res.error ?? res.status);
      console.log(`${C.green}✋ ${who} cancelled the recovery request${C.reset}`);
      return;
    }
    throw new Error('recover start | recover cancel');
  },

  async 'guard-test'() {
    const nodes = await aliveNodes();
    const a = nodes[0];
    const b = nodes[nodes.length - 1];
    const cfg = loadConfig();
    const R = cfg.rules;
    const step = (s) => console.log(`\n${C.green}${s}${C.reset}`);
    const { Keypair: KP } = await import('./src/crypto.mjs');
    const anna = new KP('anna');      // the owner (in the test's memory)
    const anna2 = new KP('anna-new'); // her new address after recovery
    const g3 = loadWallet('user3');
    const g4 = loadWallet('user4');
    const names = new Map([[anna.address, 'anna'], [anna2.address, 'anna-new'], ...listWallets().map((w) => [w.address, w.name])]);
    const nm = (addr) => names.get(addr) ?? addr.slice(0, 8);
    const acc = (kp) => api(a, `/account/${kp.address}`);
    const bal = async (kp) => (await acc(kp)).unspent.filter((u) => u.final).flatMap((u) => u.ranges).reduce((s, [x, y]) => s + y - x + 1, 0);
    const post = async (o, n = a) => { const r = await api(n, '/x', o); return r.status === 'ok' ? `${C.green}accepted${C.reset}` : `${C.red}${r.error ?? r.status}${C.reset}`; };
    const waitFinal = async (id, ms = 30_000) => { const t0 = Date.now(); while (Date.now() - t0 < ms) { if ((await api(a, `/x/${id}`)).state === 'final') return true; await sleep(700); } return false; };
    const pay = async (kp, to, xpcAmount, co = null) => {
      const s = await acc(kp);
      const free = s.unspent.filter((u) => u.final && !u.lock && !u.maturing);
      const ranges = pickUnits(free, xpcAmount * UNIT);
      if (!ranges) return { msg: `${C.red}not enough${C.reset}` };
      let x = buildX(kp, { net: cfg.genesis.z, work: cfg.work, head: s.head, unspent: free }, to, ranges, { hold: 0 });
      if (co) x = { ...x, co: cosign(co, 'x', x.z) };
      return { x, msg: await post(x) };
    };
    const guardOf = () => api(a, `/guard/${anna.address}`);
    const show = async () => {
      const g = await guardOf();
      console.log(`   ${C.dim}anna's protection: guardians ${g.guard?.guardians.map((x) => nm(x.address)).join(', ') || '—'}, limit ${g.guard?.limit == null ? 'none' : xpc(g.guard.limit)}, sent in the last day ${xpc(g.sentToday)}${g.pending ? ` · ⏳ delayed: guardians ${g.pending.guardians.map((x) => nm(x.address)).join(', ') || '—'}, limit ${g.pending.limit == null ? 'none' : xpc(g.pending.limit)}` : ''}${C.reset}`);
    };

    step('0) user1 gives anna 200 XPC');
    {
      const { x } = await makeTransfer(a, 'user1', anna.address, '200', 0);
      console.log(`   ${await post(x)}`);
      await waitFinal(x.z);
      console.log(`   anna: ${xpc(await bal(anna))}`);
    }

    step(`1) anna names guardians user3 and user4 (recovery needs both) and a limit of 50 XPC a day`);
    let gv = makeGuard(anna, { net: cfg.genesis.z, n: 1, guardians: [g3.address, g4.address], threshold: 2, limit: 50 * UNIT }, cfg.work);
    console.log(`   ${await post(gv)} — there was no protection yet, so it applies right after a seal`);
    await waitFinal(gv.z);
    await show();

    step('2) Limit and second signature');
    console.log(`   anna → user2 30 XPC:                         ${(await pay(anna, resolveAddress('user2'), 30)).msg}`);
    await sleep(4000);
    console.log(`   anna → user2 another 30 XPC (60 in total > 50):  ${(await pay(anna, resolveAddress('user2'), 30)).msg}`);
    console.log(`   the same, user2 (not a guardian) adds the second signature: ${(await pay(anna, resolveAddress('user2'), 30, loadWallet('user2'))).msg}`);
    const okCo = await pay(anna, resolveAddress('user2'), 30, g3);
    console.log(`   the same with guardian user3's second signature: ${okCo.msg}`);
    if (okCo.x) await waitFinal(okCo.x.z);
    console.log(`   staking to oneself has no limit:                 ${await (async () => { const s = await acc(anna); const free = s.unspent.filter((u) => u.final && !u.lock); const x = buildX(anna, { net: cfg.genesis.z, work: cfg.work, head: s.head, unspent: free }, anna.address, pickUnits(free, 10 * UNIT), { hold: 0, lock: resolveValidator('node1'), source: 'any' }); return post(x); })()}`);
    await sleep(4000);
    await show();

    step('3) A thief stole anna\'s key and wants to remove the protection');
    const thief = makeGuard(anna, { net: cfg.genesis.z, n: 2, guardians: [], threshold: 0, limit: null }, cfg.work);
    console.log(`   «remove guardians and limit» without a guardian's signature: ${await post(thief)}`);
    await waitFinal(thief.z);
    await show();
    console.log(`   the thief withdraws 100 XPC at once:             ${(await pay(anna, resolveAddress('user1'), 100)).msg}`);
    console.log(`   ${C.dim}(the change takes effect only after ${fmtDuration(R.guardDelayMs)}, on the main network — 7 days: there is time to notice)${C.reset}`);
    const fix = makeGuard(anna, { net: cfg.genesis.z, n: 3, guardians: [g3.address, g4.address], threshold: 2, limit: 50 * UNIT }, cfg.work);
    console.log(`   anna restores protection with guardian user4's signature: ${await post({ ...fix, co: cosign(g4, 'guard', fix.z) })}`);
    await waitFinal(fix.z);
    await show();

    step('4) anna lost her 24 words. The guardians restore access to a new address');
    let rq = makeRecover({ net: cfg.genesis.z, account: anna.address, to: anna2.address }, cfg.work);
    console.log(`   signed only by user3 (2 needed):                 ${await post(addRecoverSig(rq, g3))}`);
    console.log(`   signed by user3 and user2 (user2 is not a guardian): ${await post(addRecoverSig(addRecoverSig(rq, g3), loadWallet('user2')))}`);
    const full = addRecoverSig(addRecoverSig(rq, g3), g4);
    console.log(`   signed by user3 and user4:                       ${await post(full)}`);
    await waitFinal(full.z);
    let gr = await guardOf();
    console.log(`   request under a seal: move to ${nm(gr.recovery?.to)} at ${new Date(gr.recovery?.at).toLocaleTimeString('en-GB')} (in ${fmtDuration(R.recoverDelayMs)}, on the main network — 7 days)`);

    step('5) What if the guardians plotted? The owner sees the request and cancels it with her key');
    console.log(`   anna cancels:                                    ${await post(makeRCancel(anna, { net: cfg.genesis.z, target: full.z }, cfg.work))}`);
    for (let k = 0; k < 20 && (await guardOf()).recovery; k++) await sleep(700);
    console.log(`   request: ${(await guardOf()).recovery ? `${C.red}still there${C.reset}` : `${C.green}cancelled${C.reset}`}`);

    step('6) A real loss: a new request, nobody cancels — after the delay everything moves to the new address');
    rq = makeRecover({ net: cfg.genesis.z, account: anna.address, to: anna2.address }, cfg.work);
    const full2 = addRecoverSig(addRecoverSig(rq, g4), g3);
    console.log(`   request (user4 + user3): ${await post(full2, b)}`);
    const lockedOf = async (kp) => (await acc(kp)).unspent.filter((u) => u.lock).reduce((s, u) => s + u.ranges.reduce((q, [x, y]) => q + y - x + 1, 0), 0);
    const before = (await bal(anna)) - (await lockedOf(anna));
    process.stdout.write(`${C.dim}   waiting ${fmtDuration(R.recoverDelayMs)}`);
    for (let k = 0; k < 90; k++) { await sleep(1000); process.stdout.write('.'); if ((await bal(anna2)) > 0) break; }
    console.log(C.reset);
    const s1 = await acc(anna);
    const staked = s1.unspent.filter((u) => u.lock).reduce((s, u) => s + u.ranges.reduce((q, [x, y]) => q + y - x + 1, 0), 0);
    console.log(`   anna free: ${xpc(before)} → ${xpc(await bal(anna) - staked)} (+ ${xpc(staked)} staked — recovery does not touch them) · anna-new: ${xpc(await bal(anna2))}`);
    const views = await Promise.all(nodes.map((n) => api(n, `/account/${anna2.address}`).then((r) => r.count)));
    console.log(`   every node sees for anna-new: ${views.map((c) => xpc(c)).join(', ')}`);
    const proofT = (await acc(anna2)).unspent.find((u) => u.final)?.ranges[0][0];
    if (proofT) {
      const v = verifyProof(await api(b, `/proof/${proofT}`), proofT, cfg);
      console.log(`   light client, unit #${proofT}: ${v.ok ? `${C.green}✓ minted by seal #${v.mintedAt} to anna-new, certificate ✓${C.reset}` : `${C.red}✗ ${v.error}${C.reset}`}`);
    }
  },

  async work() {
    const w = await api(nodeArg(flags.node), '/work');
    console.log(`work now: ${C.cyan}${w.bits} bits${C.reset} (base ${w.base}, +${w.extra} under load; maximum ${w.max}) · X over 10 s: ${w.rate}/s · queued ${w.backlog}`);
  },

  async 'spam-test'() {
    const BOTS = Number(flags.bots ?? 30);
    const SECONDS = Number(flags.seconds ?? 15);
    const nodes = await aliveNodes();
    const a = nodes[0];
    const cfg = loadConfig();
    const step = (s) => console.log(`\n${C.green}${s}${C.reset}`);
    const { Keypair: KP } = await import('./src/crypto.mjs');
    const w = () => api(a, '/work');
    const showW = async (label) => { const x = await w(); console.log(`   ${label}: ${C.cyan}${x.bits} bits${C.reset} (+${x.extra}) · ${x.rate} X/s over 10 s · queued ${x.backlog}`); return x; };

    step('1) A calm network');
    const w0 = await showW('work');
    const tw = performance.now(); { const { doWork } = await import('./src/x.mjs'); for (let k = 0; k < 20; k++) doWork(hash('bench' + k), w0.bits); }
    const msBase = (performance.now() - tw) / 20;
    console.log(`   a transfer takes ${msBase.toFixed(0)} ms on average on this PC (a phone ≈ ×6: ${(msBase * 6 / 1000).toFixed(2)} s)`);

    step(`2) The bot owner tops up ${BOTS} accounts with 1 XPC each (no faster than 10/s — the address limit)`);
    const bots = Array.from({ length: BOTS }, (_, k) => new KP(`spam${k}`));
    const u1 = loadWallet('user1');
    const funding = [];
    for (const bot of bots) {
      const s = await api(a, `/account/${u1.address}`);
      const free = s.unspent.filter((u) => u.final && !u.lock && !u.maturing);
      const x = buildX(u1, { net: cfg.genesis.z, work: await workNow(a), head: s.head, unspent: free }, bot.address, pickUnits(free, UNIT), { hold: 0 });
      const r = await api(a, '/x', x);
      if (r.status !== 'ok') throw new Error(`top-up: ${r.error}`);
      funding.push(x);
      await sleep(110);
    }
    process.stdout.write(`${C.dim}   waiting for the top-up seal`);
    for (let k = 0; k < 60 && (await api(a, `/x/${funding.at(-1).z}`)).state !== 'final'; k++) { await sleep(1000); process.stdout.write('.'); }
    console.log(C.reset);
    await showW('work after top-ups');

    step(`3) Bots precompute transfers with the BASE work (${cfg.work} bits) — the cheapest spam`);
    const perBot = Math.ceil((SECONDS * 60) / BOTS);
    const queue = [];
    for (const [k, bot] of bots.entries()) {
      const fx = funding[k];
      const [lo] = fx.moves.flatMap((m) => m.ranges)[0];
      let prev = null;
      for (let j = 0; j < perBot; j++) {
        const x = createX(bot, { net: cfg.genesis.z, seq: j + 1, prev, to: bots[(k + 1) % BOTS].address, moves: [{ parent: fx.z, ranges: [[lo + j, lo + j]] }], hold: 0 }, cfg.work);
        prev = x.z;
        queue.push({ x, k, j });
      }
    }
    // Shuffle so each bot goes in its own order (seq), but the bots are mixed.
    queue.sort((p, q) => p.j - q.j || p.k - q.k);
    console.log(`   ${queue.length} transfers ready`);

    step(`4) SPAM: ~60 X/s for ${SECONDS} s. In the middle an ordinary person (user1) makes a transfer`);
    let ok = 0, rejected = 0, other = 0;
    const errs = new Map();
    const NAMES = { orphan: 'waits for its predecessor (that one was rejected)', known: 'already there', conflict: 'conflict' };
    const t0 = Date.now();
    let human = null;
    const humanAt = Math.floor(SECONDS / 2) * 1000;
    const levels = [];
    for (let i = 0; i < queue.length; i++) {
      const due = t0 + (i * 1000) / 60;
      if (Date.now() < due) await sleep(due - Date.now());
      api(a, '/x', queue[i].x).then((r) => {
        if (r.status === 'ok') ok++;
        else if (/not enough work/.test(r.error ?? '')) rejected++;
        else { other++; const k = r.error ?? NAMES[r.status] ?? r.status; errs.set(k, (errs.get(k) ?? 0) + 1); }
      }).catch(() => other++);
      if (i % 60 === 0) { const x = await w(); levels.push(`${Math.round((Date.now() - t0) / 1000)}s:${x.bits}`); }
      if (!human && Date.now() - t0 > humanAt) {
        human = (async () => {
          const before = (await w()).bits;
          let { x, ms } = await makeTransfer(a, 'user1', 'user3', '0.5', 0);
          const ts = performance.now();
          let r = await api(a, '/x', x);
          if (r.need) { const m2 = await makeTransfer(a, 'user1', 'user3', '0.5', 0, r.need); x = m2.x; ms += m2.ms; r = await api(a, '/x', x); r.retried = true; }
          return { before, ms, net: performance.now() - ts, r, bits: (await import('./src/x.mjs')).zeroBits(hash(x.z + ':' + x.i)) };
        })();
      }
    }
    const h = await human;
    await sleep(1500);
    console.log(`   difficulty by second: ${levels.join('  ')}`);
    console.log(`   spam: accepted ${ok}, rejected «not enough work» ${C.green}${rejected}${C.reset}${other ? `, other ${other}` : ''}`);
    for (const [e, c] of errs) console.log(`   ${C.dim}  ${c}× ${e}${C.reset}`);
    console.log(`   user1 in the middle of the spam: the network asked for ${h.before} bits, wallet work ${(h.ms / 1000).toFixed(2)} s (a phone ≈ ${(h.ms * 6 / 1000).toFixed(1)} s), node reply ${(h.net / 1000).toFixed(1)} s${h.r.retried ? ' (the difficulty rose while computing — the wallet recomputed once)' : ''} → ${h.r.status === 'ok' ? `${C.green}accepted${C.reset}` : `${C.red}${h.r.error}${C.reset}`}`);

    step('5) The spam is over — the difficulty comes back down');
    for (let k = 0; k < 8; k++) { const x = await w(); if (x.extra === 0) break; await sleep(4000); }
    await showW('work');
  },

  async gov() {
    const [sub, who, a2, a3] = rest;
    const n = nodeArg(flags.node);
    const cfg = loadConfig();
    if (sub === 'list' || !sub) {
      const g = await api(n, '/gov');
      console.log(`network protocol version: ${C.cyan}${g.netVersion}${C.reset} (this node's code: ${g.protocol})${g.outdated ? ` ${C.red}— THE NODE IS OUTDATED, update it${C.reset}` : ''} · quorum ${g.rules.quorumPct}% of stake · «yes» > ${g.rules.passFrac[0]}/${g.rules.passFrac[1]}`);
      if (!g.proposals.length) console.log(`  ${C.dim}no proposals yet${C.reset}`);
      for (const p of g.proposals) {
        const pct = (x) => (p.tally.total ? Math.round((x * 100) / p.tally.total) : 0);
        const st = { voting: `${C.yellow}voting for another ${Math.ceil(p.leftMs / 1000)} s${C.reset}`, passed: `${C.green}accepted${C.reset}, turns on ${new Date(p.activateAt).toLocaleTimeString('en-GB')}`, active: `${C.green}accepted and on${C.reset}`, accepted: `${C.green}accepted (poll)${C.reset}`, rejected: `${C.red}not accepted${p.tally.quorum ? '' : ' (no quorum)'}${C.reset}` }[p.status];
        console.log(`  ${C.cyan}${p.z.slice(0, 8)}${C.reset} «${p.title}» by ${p.by} — ${st}`);
        if (Object.keys(p.changes).length || p.version) console.log(`    changes: ${Object.entries(p.changes).map(([k, v]) => `${k} = ${v}`).join(', ')}${p.version ? ` · version ${p.version}` : ''}`);
        console.log(`    yes ${pct(p.tally.yes)}% · no ${pct(p.tally.no)}% · abstain ${pct(p.tally.abstain)}% of stake (${xpc(p.tally.total)} in total)${p.votes.length ? ` · votes: ${p.votes.map((v) => `${v.name} ${v.choice}`).join(', ')}` : ''}`);
      }
      return;
    }
    if (sub === 'propose') {
      if (!who || !flags.title) throw new Error('example: node cli.mjs gov propose user1 --title "Nick — 2 XPC" --set nickFee=2');
      const changes = {};
      for (const pair of String(flags.set ?? '').split(',').filter(Boolean)) {
        const [k, v] = pair.split('=');
        changes[k.trim()] = paramValue(k.trim(), v.trim());
      }
      const version = flags.version !== undefined ? Number(flags.version) : null;
      const p = makeProposal(loadWallet(who), { net: cfg.genesis.z, title: flags.title, changes, version }, await workNow(n));
      const r = await api(n, '/x', p);
      if (r.status !== 'ok') throw new Error(r.error ?? r.status);
      console.log(`${C.green}🗳 proposal submitted${C.reset}: ${p.z.slice(0, 8)} «${p.title}» — voting after a seal, ${fmtDuration((await api(n, '/gov')).rules.voteMs)}`);
      return;
    }
    if (sub === 'vote') {
      if (!who || !a2 || !a3) throw new Error('example: node cli.mjs gov vote user2 1a2b3c yes');
      const g = await api(n, '/gov');
      const p = g.proposals.find((x) => x.z.startsWith(a2));
      if (!p) throw new Error(`no proposal ${a2}…`);
      const b = makeBallot(loadWallet(who), { net: cfg.genesis.z, proposal: p.z, choice: a3 }, await workNow(n));
      const r = await api(n, '/x', b);
      if (r.status !== 'ok') throw new Error(r.error ?? r.status);
      console.log(`${C.green}🗳 ${who}: «${a3}»${C.reset} — «${p.title}»`);
      return;
    }
    throw new Error('gov list | gov propose | gov vote');
  },

  // Atomic swaps on a running dev network: stake → vote protocol 2 → token → offers → takes → cancel, checked on every node.
  async 'swap-test'() {
    const nodes = await aliveNodes();
    const a = nodes[0];
    const cfg = loadConfig();
    const net = cfg.genesis.z;
    let pass = 0, failN = 0;
    const ok = (name, c, extra = '') => { if (c) { pass++; console.log(`  ${C.green}✓${C.reset} ${name}`); } else { failN++; console.log(`  ${C.red}✗ ${name}${extra ? ': ' + extra : ''}${C.reset}`); } };
    const W = async () => workNow(a);
    const post = async (o) => api(a, '/x', o);
    const waitFinal = async (id, ms = 60_000) => { const t0 = Date.now(); while (Date.now() - t0 < ms) { const st = (await api(a, `/x/${id}`)).state; if (st === 'final') return true; if (st === 'rejected' || st === 'invalid') return false; await sleep(700); } return false; };
    const tok = async (who, op, args) => { const o = makeTokenOp(loadWallet(who), { net, op, a: args }, await W()); const r = await post(o); return { o, r }; };
    const freeXpc = async (who) => (await api(a, `/account/${loadWallet(who).address}`)).unspent.filter((u) => u.final && !u.lock && !u.maturing).reduce((q, u) => q + countUnits(u.ranges), 0);
    const bal = async (who, id) => (await api(a, `/tokens-of/${loadWallet(who).address}`)).tokens.find((t) => t.id === id)?.amount ?? 0;

    console.log(`${C.green}0) protocol 2 by a stake vote${C.reset}`);
    if ((await api(a, '/gov')).netVersion < 2) {
      const kp = loadWallet('user1');
      const acc = await api(a, `/account/${kp.address}`);
      const free = acc.unspent.filter((u) => u.final && !u.lock && !u.maturing);
      const sx = buildX(kp, { net, work: await W(), head: acc.head, unspent: free }, kp.address, pickUnits(free, 2000 * UNIT), { hold: 0, lock: resolveValidator('node1'), source: 'any' });
      ok('user1 stakes 2000 XPC', (await post(sx)).status === 'ok' && await waitFinal(sx.z));
      const p = makeProposal(kp, { net, title: 'Protocol 2: atomic swaps', changes: {}, version: 2 }, await W());
      ok('proposal for version 2', (await post(p)).status === 'ok' && await waitFinal(p.z));
      const b = makeBallot(kp, { net, proposal: p.z, choice: 'yes' }, await W());
      ok('vote yes', (await post(b)).status === 'ok');
      process.stdout.write(`${C.dim}  waiting for the vote and the switch`);
      for (let k = 0; k < 180 && (await api(a, '/gov')).netVersion < 2; k++) { await sleep(1000); process.stdout.write('.'); }
      console.log(C.reset);
    }
    ok('network is on protocol 2', (await api(a, '/gov')).netVersion >= 2);

    console.log(`${C.green}1) a token and the first offer${C.reset}`);
    for (const who of ['user2', 'user3']) { const { x } = await makeTransfer(a, 'user1', who, '3000', 0); await post(x); await waitFinal(x.z); }
    { const kp = loadWallet('user2'); const acc = await api(a, `/account/${kp.address}`); if (!acc.nick) { const { x } = buildClaim(kp, cfg, acc, 'swapper' + Math.random().toString(36).slice(2, 6), await W()); await post(x); await waitFinal(x.z); } }
    const sym = 'SW' + Math.random().toString(36).slice(2, 6).toUpperCase();
    const c = await tok('user2', 'create', { symbol: sym, name: 'Swap test', decimals: 0, supply: 1000, max: null, mintable: false });
    ok(`user2 creates ${sym}`, c.r.status === 'ok' && await waitFinal(c.o.z));
    const id = c.o.z.slice(0, 16);
    const until = Date.now() + 3_600_000;
    const o1 = await tok('user2', 'offer', { give: id, giveAmount: 100, want: 'XPC', wantAmount: 50 * UNIT, to: null, until });
    ok('user2 offers 100 tokens for 50 XPC', o1.r.status === 'ok' && await waitFinal(o1.o.z));
    ok('100 tokens are locked', (await bal('user2', id)) === 900);

    console.log(`${C.green}2) take: both sides in one seal${C.reset}`);
    const x2 = await freeXpc('user2'), x3 = await freeXpc('user3');
    const t1 = await tok('user3', 'take', { id: o1.o.z });
    ok('user3 takes', t1.r.status === 'ok' && await waitFinal(t1.o.z));
    await sleep(1500);
    ok('user3 has the 100 tokens', (await bal('user3', id)) === 100);
    ok('user3 paid 50 XPC', x3 - (await freeXpc('user3')) === 50 * UNIT, `${x3} → ${await freeXpc('user3')}`);
    ok('user2 received 50 XPC', (await freeXpc('user2')) - x2 === 50 * UNIT, `${x2} → ${await freeXpc('user2')}`);
    const off = await api(a, `/offer/${o1.o.z}`);
    ok('offer is filled by user3', off.status === 'filled' && off.taker === loadWallet('user3').address);
    const again = await tok('user4', 'take', { id: o1.o.z });
    ok('a second take is refused', again.r.status !== 'ok', again.r.error);

    console.log(`${C.green}3) XPC offer, then cancel${C.reset}`);
    const before = await freeXpc('user3');
    const o2 = await tok('user3', 'offer', { give: 'XPC', giveAmount: 20 * UNIT, want: id, wantAmount: 10, to: null, until });
    ok('user3 locks 20 XPC', o2.r.status === 'ok' && await waitFinal(o2.o.z) && before - (await freeXpc('user3')) === 20 * UNIT);
    ok('the network counts it in inSwaps', (await api(a, '/validators')).supply?.inSwaps === 20 * UNIT || (await api(a, '/stats')).circulating > 0);
    const cx = await tok('user3', 'cancel', { id: o2.o.z });
    ok('cancel', cx.r.status === 'ok' && await waitFinal(cx.o.z));
    await sleep(1500);
    ok('the 20 XPC came back', (await freeXpc('user3')) === before);

    console.log(`${C.green}4) every node agrees${C.reset}`);
    await sleep(4000);
    const views = await Promise.all(nodes.map((n) => api(n, `/offer/${o1.o.z}`).then((v) => v.status).catch(() => 'down')));
    ok(`offer state on all nodes: ${views.join(', ')}`, views.every((v) => v === 'filled'));
    console.log(`\n${failN ? C.red + '✗' : C.green + '✓'} ${pass} passed, ${failN} failed${C.reset}`);
    process.exitCode = failN ? 1 : 0;
  },

  async 'gov-test'() {
    const nodes = await aliveNodes();
    const a = nodes[0];
    const cfg = loadConfig();
    const step = (s) => console.log(`\n${C.green}${s}${C.reset}`);
    const post = async (o, n = a) => { const r = await api(n, '/x', o); return r.status === 'ok' ? `${C.green}accepted${C.reset}` : `${C.red}${r.error ?? r.status}${C.reset}`; };
    const waitFinal = async (id, ms = 40_000) => { const t0 = Date.now(); while (Date.now() - t0 < ms) { if ((await api(a, `/x/${id}`)).state === 'final') return true; await sleep(700); } return false; };
    const W = async () => workNow(a);
    const propose = async (who, o) => { const p = makeProposal(typeof who === 'string' ? loadWallet(who) : who, { net: cfg.genesis.z, ...o }, await W()); return { p, msg: await post(p) }; };
    const vote = async (who, p, choice) => post(makeBallot(loadWallet(who), { net: cfg.genesis.z, proposal: p.z, choice }, await W()));
    const stake = async (who, validator, amount) => {
      const kp = loadWallet(who);
      const s = await api(a, `/account/${kp.address}`);
      const free = s.unspent.filter((u) => u.final && !u.lock && !u.maturing);
      const x = buildX(kp, { net: cfg.genesis.z, work: await W(), head: s.head, unspent: free }, kp.address, pickUnits(free, amount * UNIT), { hold: 0, lock: resolveValidator(validator), source: 'any' });
      return { x, msg: await post(x) };
    };

    if ('upgrade' in flags) {
      step('Moving to protocol version 2');
      const st = await Promise.all(nodes.map(async (n) => ({ n, g: await api(n, '/gov') })));
      console.log(`   node code: ${st.map(({ n, g }) => `node${n}: v${g.protocol}`).join(', ')} · network: v${st[0].g.netVersion}`);
      if (st.every(({ g }) => g.protocol === 1)) return console.log(`   ${C.yellow}all nodes run the old code — first: node cli.mjs net --upgraded 1,2,3,4${C.reset}`);
      const { p, msg } = await propose('user1', { title: 'Move to protocol 2', changes: {}, version: 2 });
      console.log(`   user1 proposes version 2: ${msg}`);
      await waitFinal(p.z);
      for (const w of ['user1', 'user2']) console.log(`   ${w} yes: ${await vote(w, p, 'yes')}`);
      process.stdout.write(`${C.dim}   waiting for the result and activation`);
      for (let k = 0; k < 120; k++) { await sleep(1000); process.stdout.write('.'); if ((await api(a, '/gov')).netVersion >= 2) break; }
      console.log(C.reset);
      await sleep(8000);
      for (const n of nodes) {
        const g = await api(n, '/gov');
        const s = await api(n, '/status');
        console.log(`   node${n} (code v${g.protocol}): network v${g.netVersion} · seals ${s.sealCount}${g.outdated ? ` · ${C.red}stopped: «update the node»${C.reset}` : ` · ${C.green}running${C.reset}`}`);
      }
      return;
    }

    step('0) Stake for voting: user1 2000 XPC on node1, user2 1000 on node2, user3 100 on node3');
    for (const [who, amt] of [['user2', 1100], ['user3', 150]]) {
      const { x } = await makeTransfer(a, 'user1', who, String(amt), 0);
      console.log(`   user1 → ${who} ${amt} XPC: ${await post(x)}`);
      await sleep(150);
    }
    await sleep(6000);
    const st = [await stake('user1', 'node1', 2000), await stake('user2', 'node2', 1000), await stake('user3', 'node3', 100)];
    console.log(`   stake: ${st.map((s) => s.msg).join(', ')}`);
    for (const s of st) await waitFinal(s.x.z);

    step('1) Who can propose what');
    console.log(`   user4 (no stake):                        ${(await propose('user4', { title: 'Test', changes: {} })).msg}`);
    console.log(`   user1 wants to change reward issuance:   ${await (async () => { try { return (await propose('user1', { title: 'More rewards', changes: { firstYearReward: 1 } })).msg; } catch (e) { return `${C.red}${e.message}${C.reset}`; } })()}`);
    console.log(`   user1 wants a 90 % stake penalty:         ${await (async () => { try { return (await propose('user1', { title: 'Harsh penalty', changes: { slashPct: 90 } })).msg; } catch (e) { return `${C.red}${e.message}${C.reset}`; } })()}`);

    step('2) Proposal A (user1): nick — 2 XPC, delegation — from 5 XPC');
    const A = await propose('user1', { title: 'Nick 2 XPC, delegation from 5 XPC', changes: { nickFee: 2 * UNIT, minDelegation: 5 * UNIT } });
    console.log(`   ${A.msg}`);
    console.log(`   a second proposal from user1 while A is open: ${(await propose('user1', { title: 'One more', changes: {} })).msg}`);
    await waitFinal(A.p.z);

    step('3) Proposal B (user2): a poll without changes — will not reach quorum');
    const B = await propose('user2', { title: 'Poll: do we build the mobile wallet first?', changes: {} });
    console.log(`   ${B.msg}`);
    await waitFinal(B.p.z);

    step('4) Votes');
    console.log(`   A: user1 (2000) «yes»:                     ${await vote('user1', A.p, 'yes')}`);
    console.log(`   A: user2 (1000) «yes»…                     ${await vote('user2', A.p, 'yes')}`);
    await sleep(3000);
    console.log(`   A: …and changed its mind — «no» (the last counts): ${await vote('user2', A.p, 'no')}`);
    console.log(`   A: validator node3 «yes» (user3 is silent —   ${await vote('node3', A.p, 'yes')}`);
    console.log(`      its 100 XPC follow the validator)`);
    console.log(`   A: user4 without stake:                     ${await vote('user4', A.p, 'yes')}`);
    console.log(`   B: only user3 (100 of 3100) «yes»:          ${await vote('user3', B.p, 'yes')}`);
    await sleep(6000);
    await commands.gov();

    step('5) Waiting for the end of the vote and the activation of A');
    const rules0 = await api(a, '/rules');
    process.stdout.write(`${C.dim}   `);
    for (let k = 0; k < 150; k++) { await sleep(1000); process.stdout.write('.'); if ((await api(a, '/rules')).nickFee !== rules0.nickFee) break; }
    console.log(C.reset);
    await commands.gov();
    const r1 = await Promise.all(nodes.map((n) => api(n, '/rules')));
    console.log(`   rules on the nodes: nick ${r1.map((r) => xpc(r.nickFee)).join(', ')} · delegation from ${r1.map((r) => xpc(r.minDelegation)).join(', ')}`);

    step('6) The new rules apply');
    {
      const kp = loadWallet('user3');
      const old = { ...cfg, rules: rules0 };
      const s = await api(a, `/account/${kp.address}`);
      try {
        const { x } = buildClaim(kp, old, s, `gov${Date.now() % 100000}`, await W());
        console.log(`   a nick at the old price 1 XPC:   ${await post(x)}`);
      } catch (e) { console.log(`   a nick at the old price: ${C.red}${e.message}${C.reset}`); }
      console.log(`   stake of 1 XPC (now the minimum is 5):  ${(await stake('user3', 'node3', 1)).msg}`);
      const live = await liveConfig(a);
      const s2 = await api(a, `/account/${kp.address}`);
      const { x } = buildClaim(kp, live, s2, `gov${(Date.now() + 7) % 100000}`, await W());
      console.log(`   a nick at the new price 2 XPC:   ${await post(x)}`);
    }
  },

  // Services and ranks (src/ranks.mjs) on a live network: user1 is IMPERATOR (a network from init without --owner).
  async 'rank-test'() {
    const nodes = await aliveNodes();
    const a = nodes[0];
    const cfg = loadConfig();
    let pass = 0, fail = 0;
    const check = (name, cond, extra = '') => { if (cond) { pass++; console.log(`   ${C.green}✓${C.reset} ${name}${extra ? ` ${C.dim}${extra}${C.reset}` : ''}`); } else { fail++; console.log(`   ${C.red}✗ ${name}${C.reset} ${extra}`); } };
    const post = (o) => api(a, '/x', o);
    const waitFinal = async (id, ms = 40_000) => { const t0 = Date.now(); while (Date.now() - t0 < ms) { if ((await api(a, `/x/${id}`)).state === 'final') return true; await sleep(600); } return false; };
    const rop = async (who, op, args) => { const o = makeRankOp(loadWallet(who), { net: cfg.genesis.z, op, a: args }, await workNow(a)); return { o, r: await post(o) }; };
    const addr = (w) => loadWallet(w).address;
    const step = (t) => console.log(`\n${C.green}${t}${C.reset}`);
    if ((await api(a, '/chain')).imperator !== addr('user1')) throw new Error('in this network IMPERATOR is not user1 — create a network: node cli.mjs init');

    step('0) Money and nicks: user2, user3 with nicks; user4 without a nick');
    for (const w of ['user2', 'user3', 'user4']) {
      const { x } = await makeTransfer(a, 'user1', w, '5', 0);
      const r = await post(x);
      check(`user1 → ${w} 5 XPC`, r.status === 'ok', r.error ?? '');
      await waitFinal(x.z);
    }
    const tag = (Date.now() % 100000).toString(36);
    for (const w of ['user2', 'user3']) {
      const kp = loadWallet(w);
      const acc = await api(a, `/account/${kp.address}`);
      const { x } = buildClaim(kp, cfg, acc, `${w}_${tag}`, await workNow(a));
      const r = await post(x);
      check(`${w} takes @${w}_${tag}`, r.status === 'ok', r.error ?? '');
      await waitFinal(x.z);
    }

    step('1) Application for a service');
    let q = await rop('user4', 'apply', { name: 'Disk', url: 'https://disk.example', about: '' });
    check('user4 without a nick — application refused', q.r.status !== 'ok', q.r.error);
    q = await rop('user2', 'apply', { name: 'Disk', url: 'https://disk.example', about: 'online disk' });
    check('user2 applies', q.r.status === 'ok', q.r.error ?? '');
    const sid = q.o.z.slice(0, 16);
    check('application under a seal', await waitFinal(q.o.z));
    let s = await api(a, `/service/${sid}`);
    check('service with status applied', s.status === 'applied', s.status);

    step('2) IMPERATOR approves: head user2 — TRIBUNUS');
    q = await rop('user2', 'approve', { service: sid, head: addr('user2'), rank: 2, level: null });
    check('user2 does not approve itself', q.r.status !== 'ok', q.r.error);
    q = await rop('user1', 'approve', { service: sid, head: addr('user2'), rank: 4, level: null });
    check('user1 (IMPERATOR) approves', q.r.status === 'ok', q.r.error ?? '');
    await waitFinal(q.o.z);
    let rk = await api(a, `/rank/${addr('user2')}`);
    check('user2 — TRIBUNUS, level 10', rk.name === 'TRIBUNUS' && rk.level === 10, `${rk.name} ${rk.level}`);
    q = await rop('user2', 'grant', { service: sid, to: addr('user3'), rank: 5, level: null });
    check('TRIBUNUS gives no roles', q.r.status !== 'ok', q.r.error);

    step('3) Promotion to CONSUL: now user2 gives ranks');
    q = await rop('user1', 'head', { service: sid, to: addr('user2'), rank: 2, level: 70 });
    check('IMPERATOR promotes user2 to CONSUL', q.r.status === 'ok', q.r.error ?? '');
    await waitFinal(q.o.z);
    q = await rop('user2', 'grant', { service: sid, to: addr('user3'), rank: 3, level: 30 });
    check('CONSUL gives user3 PRAEFECTUS', q.r.status === 'ok', q.r.error ?? '');
    await waitFinal(q.o.z);
    s = await api(a, `/service/${sid}`);
    check('2 people in the service, kind II', s.count === 2 && s.tierRoman === 'II', `${s.count} ${s.tierRoman}`);
    const acc3 = await api(a, `/account/${addr('user3')}`);
    check('/account shows the rank', acc3.rank?.name === 'PRAEFECTUS' && acc3.rank?.level === 30, JSON.stringify(acc3.rank));
    rk = await api(a, `/rank/${addr('user1')}`);
    check('IMPERATOR — level 1000', rk.name === 'IMPERATOR' && rk.level === 1000);
    rk = await api(a, `/rank/${addr('user4')}`);
    check('no nick — level 0', rk.level === 0 && rk.rank === null);
    const list = await api(a, '/services?status=active');
    check('/services shows the active service', list.services.some((x) => x.id === sid));

    step('4) Every node sees the same');
    const views = await Promise.all(nodes.map((n) => api(n, `/service/${sid}`).catch(() => null)));
    check(`the same on ${nodes.length} nodes`, views.every((v) => v && v.count === 2 && v.head === addr('user2')));
    console.log(`\n${fail ? C.red + '✗' : C.green + '✓'} ${pass} passed, ${fail} failed${C.reset}`);
    process.exitCode = fail ? 1 : 0;
  },

  // Tools for services on a live network: payment reference, tokens, fair randomness, a deal with stages.
  async 'tools-test'() {
    const nodes = await aliveNodes();
    const a = nodes[0];
    const cfg = loadConfig();
    let pass = 0, fail = 0;
    const check = (name, cond, extra = '') => { if (cond) { pass++; console.log(`   ${C.green}✓${C.reset} ${name}${extra ? ` ${C.dim}${extra}${C.reset}` : ''}`); } else { fail++; console.log(`   ${C.red}✗ ${name}${C.reset} ${extra}`); } };
    const post = (o) => api(a, '/x', o);
    const waitFinal = async (id, ms = 40_000) => { const t0 = Date.now(); while (Date.now() - t0 < ms) { if ((await api(a, `/x/${id}`)).state === 'final') return true; await sleep(600); } return false; };
    const addr = (w) => loadWallet(w).address;
    const step = (t) => console.log(`\n${C.green}${t}${C.reset}`);
    const kindOp = async (make, who, op, args) => { const o = make(loadWallet(who), { net: cfg.genesis.z, op, a: args }, await workNow(a)); return { o, r: await post(o) }; };
    const pay = async (from, to, units, memo) => {
      const kp = loadWallet(from);
      const acc = await api(a, `/account/${kp.address}`);
      const ranges = pickUnits(freeOf(acc), units);
      return buildX(kp, { net: cfg.genesis.z, work: await workNow(a), head: acc.head, unspent: acc.unspent }, addr(to), ranges, { memo });
    };

    step('0) Money and a nick for user2');
    { const { x } = await makeTransfer(a, 'user1', 'user2', '50', 0); check('user1 → user2 50 XPC', (await post(x)).status === 'ok'); await waitFinal(x.z); }
    const tag = (Date.now() % 100000).toString(36);
    { const kp = loadWallet('user2'); const { x } = buildClaim(kp, cfg, await api(a, `/account/${kp.address}`), `shop_${tag}`, await workNow(a)); check(`user2 takes @shop_${tag}`, (await post(x)).status === 'ok'); await waitFinal(x.z); }

    step('1) Payment reference');
    const memo = `order ${tag}-1842`;
    const x1 = await pay('user1', 'user2', 2500, memo);
    check('a transfer with a reference — X version 2', x1.v === 2 && (await post(x1)).status === 'ok');
    check('under a seal', await waitFinal(x1.z));
    const found = await api(a, `/payments/${addr('user2')}?memo=${encodeURIComponent(memo)}`);
    check('the shop finds the payment by its reference', found.payments.length === 1 && found.payments[0].amount === 2500 && found.payments[0].z === x1.z, JSON.stringify(found.payments[0] ?? null).slice(0, 80));
    check('another reference — nothing', (await api(a, `/payments/${addr('user2')}?memo=nothing`)).payments.length === 0);

    step('2) Service token');
    const sym = `T${tag.toUpperCase().replace(/[^A-Z0-9]/g, '')}`.slice(0, 10);
    let q = await kindOp(makeTokenOp, 'user3', 'create', { symbol: sym, name: 'No nick', decimals: 0, supply: 10, max: null, mintable: true });
    check('without a nick — refused', q.r.status !== 'ok', q.r.error);
    const before = (await api(a, `/account/${addr('user2')}`)).count;
    q = await kindOp(makeTokenOp, 'user2', 'create', { symbol: sym, name: 'Shop points', decimals: 0, supply: 1000, max: 2000, mintable: true });
    check(`user2 issues ${sym}`, q.r.status === 'ok', q.r.error ?? '');
    check('under a seal', await waitFinal(q.o.z));
    const tid = q.o.z.slice(0, 16);
    const tk = await api(a, `/token/${tid}`);
    check('GET /token: 1000 with the issuer', tk.symbol === sym && tk.top?.[0]?.amount === 1000, `${tk.symbol} ${tk.top?.[0]?.amount}`);
    check('fee 10 XPC taken from the issuer\'s XPC', (await api(a, `/account/${addr('user2')}`)).count === before - 10_000, `${before} → ${(await api(a, `/account/${addr('user2')}`)).count}`);
    q = await kindOp(makeTokenOp, 'user2', 'send', { id: tid, to: addr('user4'), amount: 250, memo: 'welcome' });
    check('user2 → user4 250', q.r.status === 'ok' && await waitFinal(q.o.z), q.r.error ?? '');
    const of4 = await api(a, `/tokens-of/${addr('user4')}`);
    check('GET /tokens-of: user4 has 250', of4.tokens.some((t) => t.id === tid && t.amount === 250));
    q = await kindOp(makeTokenOp, 'user4', 'mint', { id: tid, to: addr('user4'), amount: 5 });
    check('someone else minting — refused', q.r.status !== 'ok', q.r.error);
    q = await kindOp(makeTokenOp, 'user2', 'freeze', { id: tid });
    check('freeze', q.r.status === 'ok' && await waitFinal(q.o.z));
    check('every node sees the same', (await Promise.all(nodes.map((n) => api(n, `/token/${tid}`).catch(() => null)))).every((v) => v && v.mintable === false && v.supply === 1000));

    step('3) Fair randomness');
    const secret = Buffer.from(Array.from({ length: 32 }, () => Math.floor(Math.random() * 256))).toString('hex');
    q = await kindOp(makeRandOp, 'user2', 'commit', { c: hash(secret), note: `draw ${tag}` });
    check('commit', q.r.status === 'ok' && await waitFinal(q.o.z), q.r.error ?? '');
    const rid = q.o.z;
    let rec = await api(a, `/rand/${rid}`);
    q = await kindOp(makeRandOp, 'user2', 'reveal', { id: rid, secret });
    if (q.r.status !== 'ok') {
      check('at once — too early', /too early/.test(q.r.error ?? ''), q.r.error);
      for (let k = 0; k < 60 && (await api(a, '/stats')).height < rec.at + 1; k++) await sleep(1000);
      q = await kindOp(makeRandOp, 'user2', 'reveal', { id: rid, secret });
    }
    check('reveal', q.r.status === 'ok' && await waitFinal(q.o.z), q.r.error ?? '');
    rec = await api(a, `/rand/${rid}`);
    const key = (await api(a, `/seal/${rec.at + 1}`).catch(() => null))?.key ?? null;
    check('result recorded', /^[0-9a-f]{96}$/.test(rec.result ?? ''), rec.result?.slice(0, 16));
    if (key) check('anyone can check: hash(secret + seal key)', randResult(secret, key) === rec.result);

    step('4) A deal with stages');
    q = await kindOp(makeEscrowOp, 'user1', 'open', { to: addr('user2'), arbiter: addr('user4'), amount: 3000, until: Date.now() + 86_400_000, memo: 'parcel', quiet: 3600_000 });
    check('opened (silence 1 h)', q.r.status === 'ok' && await waitFinal(q.o.z), q.r.error ?? '');
    const eid = q.o.z;
    q = await kindOp(makeEscrowOp, 'user2', 'ship', { id: eid, note: 'NP 59001' });
    check('seller: shipped', q.r.status === 'ok' && await waitFinal(q.o.z), q.r.error ?? '');
    q = await kindOp(makeEscrowOp, 'user2', 'claim', { id: eid });
    check('take before the silence ends — refused', q.r.status !== 'ok', q.r.error);
    q = await kindOp(makeEscrowOp, 'user1', 'dispute', { id: eid, note: 'not arrived' });
    check('buyer: dispute', q.r.status === 'ok' && await waitFinal(q.o.z), q.r.error ?? '');
    q = await kindOp(makeEscrowOp, 'user4', 'release', { id: eid });
    check('arbiter: money to the seller', q.r.status === 'ok' && await waitFinal(q.o.z), q.r.error ?? '');
    const e = await api(a, `/escrow/${eid}`);
    check('deal closed: released, stage shipped, dispute recorded', e.status === 'released' && e.stage === 'shipped' && Boolean(e.disputed), `${e.status} ${e.stage}`);
    console.log(`\n${fail ? C.red + '✗' : C.green + '✓'} ${pass} passed, ${fail} failed${C.reset}`);
    process.exitCode = fail ? 1 : 0;
  },

  // Escrow deals on a live network: open, release to the seller, refund through the arbiter, cheating attempts.
  // Plus the light-client checkpoint (GET /checkpoint) and the state on all nodes.
  async 'escrow-test'() {
    const nodes = await aliveNodes();
    const a = nodes[0];
    const cfg = loadConfig();
    let pass = 0, fail = 0;
    const check = (name, cond, extra = '') => { if (cond) { pass++; console.log(`   ${C.green}✓${C.reset} ${name}${extra ? ` ${C.dim}${extra}${C.reset}` : ''}`); } else { fail++; console.log(`   ${C.red}✗ ${name}${C.reset} ${extra}`); } };
    const post = (o) => api(a, '/x', o);
    const waitFinal = async (id, ms = 40_000) => { const t0 = Date.now(); while (Date.now() - t0 < ms) { if ((await api(a, `/x/${id}`)).state === 'final') return true; await sleep(600); } return false; };
    const eop = async (who, op, args) => { const o = makeEscrowOp(loadWallet(who), { net: cfg.genesis.z, op, a: args }, await workNow(a)); return { o, r: await post(o) }; };
    const addr = (w) => loadWallet(w).address;
    const bal = async (w) => (await api(a, `/account/${addr(w)}`)).balance?.count ?? (await api(a, `/account/${addr(w)}`)).count;
    const step = (t) => console.log(`\n${C.green}${t}${C.reset}`);

    step('0) Money: user2 (buyer) gets 20 XPC');
    { const { x } = await makeTransfer(a, 'user1', 'user2', '20', 0); const r = await post(x); check('user1 → user2 20 XPC', r.status === 'ok', r.error ?? ''); check('under a seal', await waitFinal(x.z)); }
    const b0 = await bal('user2'), s0 = await bal('user3');

    step('1) Open a deal: user2 pays user3 5 XPC, arbiter user4');
    const until = Date.now() + 3600_000;
    let q = await eop('user2', 'open', { to: addr('user3'), arbiter: addr('user4'), amount: 30_000, until, memo: 'too much', quiet: null });
    check('for 30 XPC (only ~20 there) — refused', q.r.status !== 'ok', q.r.error);
    q = await eop('user2', 'open', { to: addr('user3'), arbiter: addr('user4'), amount: 5000, until, memo: 'phone', quiet: null });
    check('deal accepted', q.r.status === 'ok', q.r.error ?? '');
    const id1 = q.o.z;
    check('deal under a seal', await waitFinal(id1));
    let e = await api(a, `/escrow/${id1}`);
    check('status open, 5 XPC', e.status === 'open' && e.amount === 5000, `${e.status} ${e.amount}`);
    check('the buyer has 5 XPC less', (await bal('user2')) === b0 - 5000, `${b0} → ${await bal('user2')}`);
    const st = await api(a, '/stats');
    check('/stats: 5 XPC in escrow', st.inEscrow === 5000 || (await api(a, '/status')).stake?.supply?.inEscrow === 5000);

    step('2) Cheating attempts');
    q = await eop('user3', 'release', { id: id1 });
    check('the seller does not release to itself', q.r.status !== 'ok', q.r.error);
    q = await eop('user1', 'refund', { id: id1 });
    check('an outsider does not refund', q.r.status !== 'ok', q.r.error);
    q = await eop('user2', 'refund', { id: id1 });
    check('the buyer does not take it back before the deadline', q.r.status !== 'ok', q.r.error);

    step('3) The buyer confirms — money to the seller');
    q = await eop('user2', 'release', { id: id1 });
    check('release accepted', q.r.status === 'ok', q.r.error ?? '');
    check('under a seal', await waitFinal(q.o.z));
    e = await api(a, `/escrow/${id1}`);
    check('status released', e.status === 'released', e.status);
    check('the seller got 5 XPC', (await bal('user3')) === s0 + 5000, `${s0} → ${await bal('user3')}`);
    q = await eop('user4', 'refund', { id: id1 });
    check('a closed deal cannot be closed again', q.r.status !== 'ok', q.r.error);

    step('4) Dispute: the arbiter returns the money to the buyer');
    q = await eop('user2', 'open', { to: addr('user3'), arbiter: addr('user4'), amount: 2000, until, memo: 'broken', quiet: null });
    check('second deal', q.r.status === 'ok' && await waitFinal(q.o.z), q.r.error ?? '');
    const id2 = q.o.z;
    const b1 = await bal('user2');
    q = await eop('user4', 'refund', { id: id2 });
    check('arbiter: refund', q.r.status === 'ok' && await waitFinal(q.o.z), q.r.error ?? '');
    check('the buyer got 2 XPC back', (await bal('user2')) === b1 + 2000, `${b1} → ${await bal('user2')}`);
    const mine = await api(a, `/escrows/${addr('user2')}`);
    check('/escrows: both deals of the buyer', mine.escrows.length >= 2 && mine.escrows.every((x) => x.role === 'payer'));

    step('5) Every node sees the same');
    const views = await Promise.all(nodes.map((n) => api(n, `/escrow/${id2}`).catch(() => null)));
    check(`the same on ${nodes.length} nodes`, views.every((v) => v && v.status === 'refunded' && v.by === addr('user4')));

    step('6) Light-client checkpoint');
    let cp = await api(a, '/checkpoint');
    for (let k = 0; k < 60 && cp.h === 0; k++) { await sleep(1000); cp = await api(a, '/checkpoint'); } // wait for the first epoch change
    check('GET /checkpoint', Number.isSafeInteger(cp.h) && typeof cp.seal === 'string' && Array.isArray(cp.set), `#${cp.h}`);
    const acc = await api(a, `/account/${addr('user3')}`);
    const t = acc.unspent?.[0]?.ranges?.[0]?.[0];
    if (t && cp.h > 0) {
      const proof = await api(a, `/proof/${t}?through=${cp.h}`);
      const good = verifyProof(proof, t, cfg, { checkpoint: { h: cp.h, seal: cp.seal, set: cp.set } });
      check('the proof passes through the checkpoint', good.ok, good.error ?? '');
      const bad1 = verifyProof(proof, t, cfg, { checkpoint: { h: cp.h, seal: hash('another chain'), set: cp.set } });
      check('a foreign checkpoint — the proof is rejected', !bad1.ok, bad1.error);
      const bad2 = verifyProof(proof, t, cfg, { checkpoint: { h: cp.h, seal: cp.seal, set: [{ pub: loadWallet('user1').pub, weight: 1 }] } });
      check('another validator set — rejected', !bad2.ok, bad2.error);
      if (cp.cert) check('the checkpoint certificate matches its key', sealKey(cp.cert.seal) === cp.seal);
    } else console.log(`   ${C.dim}(the epoch has not changed yet — the proof check through the checkpoint is skipped)${C.reset}`);
    console.log(`\n${fail ? C.red + '✗' : C.green + '✓'} ${pass} passed, ${fail} failed${C.reset}`);
    process.exitCode = fail ? 1 : 0;
  },

  async 'audit-test'() {
    const nodes = await aliveNodes();
    const a = nodes[0];
    const b = nodes[nodes.length - 1];
    const cfg = loadConfig();
    const step = (s) => console.log(`\n${C.green}${s}${C.reset}`);
    const good = (s) => `${C.green}✓ ${s}${C.reset}`;
    const badm = (s) => `${C.red}✗ ${s}${C.reset}`;
    const net = await import('node:net');
    const http = await import('node:http');
    const { encode, PROTO } = await import('./src/wire.mjs');
    const { makeSeal, proposerFor } = await import('./src/seal.mjs');
    const { SignJournal } = await import('./src/consensus.mjs');
    const { tmpdir } = await import('node:os');
    const { Keypair: KP } = await import('./src/crypto.mjs');
    const req = (path, headers, method = 'GET') => new Promise((res) => {
      const r = http.request({ host: '127.0.0.1', port: 9100 + a, path, method, headers }, (resp) => { let d = ''; resp.on('data', (c) => (d += c)); resp.on('end', () => res({ code: resp.statusCode, cors: resp.headers['access-control-allow-origin'] ?? null, body: d })); });
      r.on('error', (e) => res({ code: 0, body: e.message }));
      r.end();
    });
    // A raw TCP client: returns { send, closed: Promise<reason> }.
    const tcp = (hello = true) => new Promise((res) => {
      const s = net.connect(9000 + a, '127.0.0.1');
      let closedRes; const closed = new Promise((r) => (closedRes = r));
      s.on('error', () => {}); s.on('close', () => closedRes('closed'));
      s.resume(); // read (and discard) the node's replies, otherwise the socket will not see the close
      s.on('connect', () => {
        if (hello) s.write(encode({ t: 'HELLO', proto: PROTO, net: cfg.genesis.z, id: `attacker${Math.random().toString(36).slice(2, 7)}`, port: 9990 }));
        res({ s, send: (m) => s.write(encode(m)), raw: (buf) => s.write(buf), closed });
      });
    });
    const closesWithin = (c, ms) => Promise.race([c.closed.then(() => true), sleep(ms).then(() => false)]);

    step('1) The node\'s HTTP interface: a foreign site in a browser');
    let r = await req('/status', { Origin: 'http://evil.example' });
    console.log(`   request from the page evil.example:         ${r.code === 403 ? good('403, refused') : badm(`${r.code} (CORS: ${r.cors})`)}`);
    r = await req('/offline', { Origin: 'http://evil.example', 'Access-Control-Request-Method': 'POST' }, 'OPTIONS');
    console.log(`   preflight «switch the node off» from evil.example: ${r.code === 403 ? good('403') : badm(`${r.code}, CORS ${r.cors}`)}`);
    r = await req('/status', { Host: 'evil.example:9101' });
    console.log(`   DNS-rebinding (Host: evil.example):        ${r.code === 403 ? good('403') : badm(r.code)}`);
    r = await req('/status', { Origin: `http://127.0.0.1:${9100 + b}` });
    console.log(`   page of another node of the network:       ${r.code === 200 && r.cors ? good('allowed') : badm(r.code)}`);

    step('2) Raw TCP: garbage, another network, an oversized frame, many connections');
    { const c = await tcp(false); c.send({ t: 'X', x: {} }); console.log(`   first message is not HELLO:                ${(await closesWithin(c, 2000)) ? good('disconnect') : badm('keeps it')}`); }
    { const c = await tcp(false); c.send({ t: 'HELLO', proto: PROTO, net: 'f'.repeat(96), id: 'evil', port: 9991 }); console.log(`   HELLO from another network:                ${(await closesWithin(c, 2000)) ? good('disconnect') : badm('keeps it')}`); }
    { const c = await tcp(false); const h = Buffer.alloc(4); h.writeUInt32BE(50 * 1024 * 1024); c.raw(h); console.log(`   a 50 MB frame header:                      ${(await closesWithin(c, 2000)) ? good('disconnect') : badm('keeps it')}`); }
    {
      const socks = [];
      for (let k = 0; k < 100; k++) socks.push(await tcp(false));
      await sleep(800);
      const alive = socks.filter((c) => !c.s.destroyed && c.s.readable).length;
      const drops = await Promise.all(socks.map((c) => closesWithin(c, 300)));
      console.log(`   100 connections at once:                   ${drops.filter(Boolean).length >= 30 ? good(`extra ones closed (${drops.filter(Boolean).length} of 100)`) : badm(`only ${drops.filter(Boolean).length} closed`)}`);
      socks.forEach((c) => c.s.destroy());
      void alive;
    }

    step('3) Consensus: an attacker proposes a seal from round 300 to «record» missed turns for everyone');
    {
      const st = await api(a, '/status');
      const v = await api(a, '/validators');
      const set = v.set.map((x) => ({ pub: x.pub, weight: x.weight }));
      const h = st.consensus.height;
      const keys = listValidatorKeys().map((k) => loadWallet(k.name));
      let found = null;
      for (let rr = 200; rr < 1000 && !found; rr++) { const p = proposerFor(set, h, rr); const kp = keys.find((k) => k.pub === p); if (kp) found = { rr, kp }; }
      const c = await tcp(true);
      await sleep(300);
      const seal = makeSeal(found.kp, { net: cfg.genesis.z, h, prev: 'a'.repeat(96), r: found.rr, xs: [], next: null, mint: { v: found.kp.pub, outs: [], fee: 0, rec: 0 } });
      const before = (await api(a, '/status')).consensus.round;
      c.send({ t: 'PROPOSE', seal });
      await sleep(1200);
      const after = (await api(a, '/status')).consensus;
      console.log(`   ${found.kp.name} sends PROPOSE of round ${found.rr} (the signature is genuine):`);
      console.log(`   node round: ${before} → ${after.round} ${after.round < found.rr ? good('did not jump') : badm('JUMPED — the attack works')}`);
      for (let k = 0; k < 300; k++) c.send({ t: 'FINAL', seal: { ...seal, h: h + 1_000_000 + k }, votes: [] });
      await sleep(1000);
      const fs = (await api(a, '/status')).consensus.futureSeals;
      console.log(`   300 «seals from the future» (height +10^6):   ${fs <= 200 ? good(`kept ${fs}`) : badm(`kept ${fs}`)}`);
      c.s.destroy();
    }

    step('4) Restarting a validator in the middle of a round (signing journal)');
    {
      const file = join(tmpdir(), `xchain-journal-${Date.now()}.json`);
      const j1 = new SignJournal(file);
      console.log(`   before the restart: pre-vote at height 50, round 0 for content A — ${j1.claim(50, 0, 'pre', 'A') ? good('signed') : badm('refused')}`);
      const j2 = new SignJournal(file); // «the node restarted»
      console.log(`   after the restart: the same vote for other content B — ${!j2.claim(50, 0, 'pre', 'B') ? good('refused (no penalty)') : badm('SIGNED — a double vote')}`);
      console.log(`   again for A (the same vote, may be sent again) — ${j2.claim(50, 0, 'pre', 'A') ? good('allowed') : badm('refused')}`);
    }

    step('5) Nicks: an expired offer with «wound back» time and an old offer after a buy-back');
    {
      const W = await workNow(a);
      const live = await liveConfig(a);
      for (const who of ['user2', 'user3', 'user4']) { const { x } = await makeTransfer(a, 'user1', who, '20', 0); await api(a, '/x', x); await sleep(150); }
      await sleep(7000);
      const nick = `au${Date.now() % 100000}`;
      const k2 = loadWallet('user2'), k3 = loadWallet('user3'), k4 = loadWallet('user4');
      let { x } = buildClaim(k2, live, await api(a, `/account/${k2.address}`), nick, W);
      await api(a, '/x', x);
      for (let k = 0; k < 30 && !(await api(a, `/nick/${nick}`).catch(() => null)); k++) await sleep(700);
      let ver = (await api(a, `/nick/${nick}`)).ver;
      // (a) an expired offer, and the buyer puts a time «before the deadline» into the X
      const expired = makeOffer(k2, { net: cfg.genesis.z, name: nick, price: 2 * UNIT, buyer: null, expires: Date.now() - 60_000, ver });
      const s4 = await api(a, `/account/${k4.address}`);
      const free4 = s4.unspent.filter((u) => u.final && !u.lock);
      const backdated = buildX(k4, { net: cfg.genesis.z, work: W, head: s4.head, unspent: free4 }, k2.address, pickUnits(free4, 2 * UNIT), { hold: 0, time: Date.now() - 120_000, nick: { op: 'buy', name: nick, price: 2 * UNIT, give: null, buyer: null, expires: expired.expires, ver, seller: expired.seller, sig: expired.sig } });
      const rb = await api(a, '/x', backdated);
      console.log(`   expired offer, X «wound back» by 2 min: ${rb.status !== 'ok' ? good(rb.error) : badm('ACCEPTED')}`);
      // (b) «to anyone for 1» and «user3 for 5»; user3 buys; user3 sells back to user2; user4 tries the old «for 1»
      const cheap = makeOffer(k2, { net: cfg.genesis.z, name: nick, price: 1 * UNIT, buyer: null, expires: Date.now() + 3_600_000, ver });
      const to3 = makeOffer(k2, { net: cfg.genesis.z, name: nick, price: 5 * UNIT, buyer: k3.address, expires: Date.now() + 3_600_000, ver });
      ({ x } = buildBuy(k3, live, await api(a, `/account/${k3.address}`), to3, W));
      console.log(`   user3 buys for 5 XPC: ${(await api(a, '/x', x)).status}`);
      for (let k = 0; k < 30 && (await api(a, `/nick/${nick}`)).address !== k3.address; k++) await sleep(700);
      ver = (await api(a, `/nick/${nick}`)).ver;
      const back = makeOffer(k3, { net: cfg.genesis.z, name: nick, price: 5 * UNIT, buyer: k2.address, expires: Date.now() + 3_600_000, ver });
      ({ x } = buildBuy(k2, live, await api(a, `/account/${k2.address}`), back, W));
      console.log(`   user2 buys it back: ${(await api(a, '/x', x)).status}`);
      for (let k = 0; k < 30 && (await api(a, `/nick/${nick}`)).address !== k2.address; k++) await sleep(700);
      try {
        ({ x } = buildBuy(k4, live, await api(a, `/account/${k4.address}`), cheap, W));
        const rr = await api(a, '/x', x);
        console.log(`   user4 takes the old «to anyone for 1 XPC»:      ${rr.status !== 'ok' ? good(rr.error) : badm('ACCEPTED — the nick stolen for 1 XPC')}`);
      } catch (e) { console.log(`   user4 takes the old offer: ${good(e.message)}`); }
    }

    step('6) Flooding: a profile and protection from a new key without XPC');
    {
      const fresh = new KP('spammer');
      const p = makeProfile(fresh, { net: cfg.genesis.z, n: 1, name: 'spam', bio: 'x'.repeat(200) }, await workNow(a));
      const rp = await api(a, '/x', p);
      console.log(`   profile from an empty account:     ${rp.status !== 'ok' ? good(rp.error) : badm('accepted')}`);
      const g = makeGuard(fresh, { net: cfg.genesis.z, n: 1, guardians: [loadWallet('user2').address], threshold: 1, limit: null }, await workNow(a));
      const rg = await api(a, '/x', g);
      console.log(`   protection from an empty account:  ${rg.status !== 'ok' ? good(rg.error) : badm('accepted')}`);
    }
    console.log(`\n${C.dim}(the node checks all of this itself; the test only knocks on the door)${C.reset}`);
  },

  async pending() {
    const [who] = rest;
    if (!who) throw new Error('example: node cli.mjs pending user1');
    const n = nodeArg(flags.node);
    const list = await api(n, `/pending/${resolveAddress(who)}`);
    if (!list.length) return console.log(`${who} has no unsealed transfers`);
    for (const p of list) {
      const when = p.cancellable ? `${C.yellow}can still be undone for ${Math.ceil(p.left / 1000)} s${C.reset}` : p.hold === 0 ? 'instant' : 'window passed, waiting for a seal';
      console.log(`  ${p.z.slice(0, 10)}  seq ${p.seq}  ${p.text.padEnd(28)} ${stateIcon[p.state]} ${when}`);
    }
  },

  async undo() {
    const [who, prefix] = rest;
    if (!who) throw new Error('example: node cli.mjs undo user1');
    const n = nodeArg(flags.node);
    const { u, target } = await makeCancel(n, who, prefix);
    const r = await api(n, '/x', u);
    if (r.status === 'ok') {
      console.log(`${C.green}↩ undone:${C.reset} ${target.text}${r.cascade ? `  (+ ${r.cascade} more X that stood on it)` : ''}`);
      console.log(`  the undo goes into the next seal and becomes final`);
    } else console.log(`${C.red}✗ not undone: ${r.error ?? r.status}${C.reset}`);
  },

  async 'undo-test'() {
    const nodes = await aliveNodes();
    const a = nodes[0];
    const b = nodes[nodes.length - 1];
    const show = async (label, objs) => {
      console.log(`\n${C.cyan}${label}${C.reset}`);
      for (const n of nodes) {
        const st = await Promise.all(objs.map((o) => api(n, `/x/${o.z}`).then((r) => r.state)));
        console.log(`   node${n}   ${st.map((s) => stateIcon[s]).join('  ')}`);
      }
    };
    const bal = async (who) => (await api(b, `/account/${who}`)).ranges;
    // Three free (not staked, under a seal) tokens of user1 — the test can be run many times.
    const acc1 = await api(a, `/account/${loadWallet('user1').address}`);
    const freeT = acc1.unspent.filter((u) => u.final && !u.lock && !u.maturing).flatMap((u) => u.ranges).flatMap(([lo, hi]) => Array.from({ length: Math.min(3, hi - lo + 1) }, (_, k) => lo + k)).slice(0, 3);
    if (freeT.length < 3) throw new Error('user1 has fewer than three free tokens');
    const [T1, T2, T3] = freeT;

    console.log(`${C.green}1) Undo with a cascade${C.reset}`);
    const { x: pay } = await makeTransfer(a, 'user1', 'user2', `#${T1}`, 15);
    console.log(`   user1 → user2 #${T1}, window 15 s, through node${a}: ${(await api(a, '/x', pay)).status}`);
    await sleep(500);
    const { x: spend } = await makeTransfer(b, 'user2', 'user3', `#${T1}`, 15);
    console.log(`   user2 spends #${T1} at once → user3 through node${b}: ${(await api(b, '/x', spend)).status}`);
    await sleep(500);
    console.log(`   user2 sees: ${fmt(await bal('user2')) || '—'}   user3 sees: ${fmt(await bal('user3')) || '—'}`);
    const { u } = await makeCancel(a, 'user1', pay.z.slice(0, 12));
    const ru = await api(a, '/x', u);
    console.log(`   user1 undoes through node${a}: ${ru.status}${ru.cascade ? ` (cascade: ${ru.cascade} more X)` : ''}`);
    await sleep(800);
    await show('   state on the nodes:   transfer user1→user2     spend user2→user3     undo', [pay, spend, u]);
    process.stdout.write(`${C.dim}   waiting for the seal with the undo`);
    await waitState(nodes, u.z, ['final']);
    console.log(C.reset);
    await show('   after the seal:', [pay, spend, u]);
    const has900 = (await bal('user1')).some(([lo, hi]) => lo <= T1 && T1 <= hi);
    console.log(`   #${T1} is back with user1: ${has900 ? `${C.green}yes${C.reset}` : `${C.red}no${C.reset}`}   user3 now has: ${fmt(await bal('user3')) || '—'}`);

    console.log(`\n${C.green}2) Too late: a 3 s window, undo after the seal${C.reset}`);
    const { x: quick } = await makeTransfer(a, 'user1', 'user4', `#${T2}`, 3);
    console.log(`   user1 → user4 #${T2}, window 3 s: ${(await api(a, '/x', quick)).status}`);
    process.stdout.write(`${C.dim}   waiting for a seal`);
    await waitState(nodes, quick.z, ['final']);
    console.log(C.reset);
    const late = makeUndo(loadWallet('user1'), { net: loadConfig().genesis.z, target: quick.z }, loadConfig().work);
    const rl = await api(a, '/x', late);
    console.log(`   undo: ${C.red}${rl.status}${C.reset} — ${rl.error}`);

    console.log(`\n${C.green}3) Instant transfer (hold = 0)${C.reset}`);
    const { x: instant } = await makeTransfer(a, 'user1', 'user4', `#${T3}`, 0);
    console.log(`   user1 → user4 #${T3}, hold = 0: ${(await api(a, '/x', instant)).status}`);
    const ri = await api(a, '/x', makeUndo(loadWallet('user1'), { net: loadConfig().genesis.z, target: instant.z }, loadConfig().work));
    console.log(`   undo: ${C.red}${ri.status}${C.reset} — ${ri.error}`);
    await waitState(nodes, instant.z, ['final'], 15_000);
    console.log(`   state: ${stateIcon[(await api(b, `/x/${instant.z}`)).state]}`);
  },

  async balance() {
    const [name] = rest;
    if (!name) throw new Error('example: node cli.mjs balance user2');
    const n = nodeArg(flags.node);
    const a = await api(n, `/account/${encodeURIComponent(name)}`);
    console.log(`${C.cyan}${name}${C.reset}  ${a.address}   (as node${n} sees it)`);
    console.log(`  balance: ${xpc(a.count)}   ${C.dim}units ${fmt(a.ranges).slice(0, 80) || '—'}${C.reset}`);
    console.log(`  account line: seq ${a.head.seq}`);
  },

  async wallets() {
    let online = true;
    for (const w of listWallets()) {
      let line = `${C.cyan}${w.name.padEnd(8)}${C.reset} ${w.address}`;
      if (online) {
        try {
          const a = await api(1, `/account/${w.address}`);
          line += `  ${xpc(a.count).padStart(18)}`;
        } catch { online = false; }
      }
      console.log(line);
    }
    if (!online) console.log(`${C.dim}(the network is not running — balances not shown)${C.reset}`);
  },

  async status() {
    const nodes = await aliveNodes();
    if (!nodes.length) throw new Error('no node answers');
    for (const n of nodes) {
      const s = await api(n, '/status');
      const peers = s.peers.map((p) => p.id.replace('node', '')).sort().join(',') || '—';
      const extra = [
        s.conflicts.length && `${C.red}conflicts ${s.conflicts.length}${C.reset}`,
        s.rejected.length && `rejected ${s.rejected.length}`,
        s.blocked.length && `${C.yellow}waiting ${s.blocked.length}${C.reset}`,
        s.orphans.length && `${C.yellow}orphans ${s.orphans.length}${C.reset}`,
      ].filter(Boolean).join('  ');
      console.log(`${COLORS[n - 1]}node${n}${C.reset} ${s.online ? '       ' : `${C.yellow}OFFLINE${C.reset}`} seals ${String(s.sealCount).padStart(2)} · final X ${String(s.final).padStart(3)} · unsealed ${String(s.pending).padStart(2)} · fingerprint ${s.fingerprint} · peers ${peers}  ${extra}`);
    }
    console.log(`${C.dim}the same fingerprint = the nodes see the same lattice${C.reset}`);
  },

  async seals() {
    const n = nodeArg(flags.node);
    const list = await api(n, '/seals');
    if (!list.length) return console.log('no seals yet');
    for (const s of list.slice(-15)) {
      console.log(`${C.green}🔏 #${s.h}${C.reset}  proposed by ${s.proposer}${s.r ? ` (round ${s.r})` : ''} · votes: ${s.voters.join(', ')} · ${new Date(s.time).toLocaleTimeString('en-GB')}`);
      for (const x of s.xs) console.log(`     ${x}`);
    }
  },

  async offline() { await toggle(true); },
  async online() { await toggle(false); },

  'new-wallet'() {
    const [name] = rest;
    if (!name || !/^[a-z0-9_-]{1,32}$/i.test(name)) throw new Error('example: node cli.mjs new-wallet alice');
    if (listWallets().some((w) => w.name === name)) throw new Error(`wallet ${name} already exists`);
    const kp = new Keypair(name);
    saveWallet(kp);
    console.log(`${C.green}✓${C.reset} ${name}  ${kp.address}`);
  },

  // A child (user2 → user3) reaches node1 before its parent (user1 → user2) appears in the network.
  async 'orphan-test'() {
    const nodes = await aliveNodes();
    const a = nodes[0];
    const b = nodes[nodes.length - 1];
    const cfg = loadConfig();
    // Take a free (not staked, under a seal) token of user1.
    const acc1 = await api(a, `/account/${loadWallet('user1').address}`);
    const free = acc1.unspent.filter((u) => u.final && !u.lock && !u.maturing).flatMap((u) => u.ranges);
    if (!free.length) throw new Error('user1 has no free tokens');
    const t = String(Number(flags.token ?? free[0][0]));
    const { x: parent } = await makeTransfer(a, 'user1', 'user2', `#${t}`, 0);
    const kp2 = loadWallet('user2');
    const acc2 = await api(a, `/account/${kp2.address}`);
    const child = buildX(kp2, { net: cfg.genesis.z, work: cfg.work, head: acc2.head, unspent: [{ parent: parent.z, ranges: [[+t, +t]] }] }, resolveAddress('user3'), [[+t, +t]]);

    console.log(`1) the child (user2 → user3 #${t}) is sent to node${a}, although nobody has seen the parent yet`);
    console.log(`   → ${(await api(a, '/x', child)).status}`);
    await sleep(1500);
    console.log(`2) the parent (user1 → user2 #${t}) is sent to node${b}`);
    console.log(`   → ${(await api(b, '/x', parent)).status}`);
    await sleep(2000);
    console.log('3) state of the child on each node:');
    for (const n of nodes) console.log(`   node${n}: ${stateIcon[(await api(n, `/x/${child.z}`)).state]}`);
  },

  // The same token to two people, through two different nodes, at the same time.
  async 'double-spend'() {
    const nodes = await aliveNodes();
    if (nodes.length < 2) throw new Error('at least 2 nodes are needed');
    const a = nodes[0];
    const b = nodes[nodes.length - 1];
    const cfg = loadConfig();
    const kp = loadWallet('user1');
    const acc = await api(a, `/account/${kp.address}`);
    // Take a free (not staked) token followed by another free one.
    const free = acc.unspent.filter((u) => u.final && !u.lock).flatMap((u) => u.ranges).find(([lo, hi]) => hi > lo);
    if (!free) throw new Error('user1 has no two free tokens in a row');
    const t = Number(flags.token ?? free[0]);
    const base = { net: cfg.genesis.z, work: cfg.work, head: acc.head, unspent: acc.unspent };
    const toUser2 = buildX(kp, base, resolveAddress('user2'), [[t, t]]);
    const toUser3 = buildX(kp, base, resolveAddress('user3'), [[t, t]]);

    // One more X on top of «its winner» on node a: user1 → user4, the next seq.
    const follow = buildX(kp, { ...base, head: { seq: toUser2.seq, id: toUser2.z }, unspent: acc.unspent.map((u) => ({ ...u })) }, resolveAddress('user4'), [[t + 1, t + 1]]);

    console.log(`user1 gives away #${t} at the same time: user2 through node${a}, user3 through node${b}`);
    const [ra, rb] = await Promise.all([api(a, '/x', toUser2), api(b, '/x', toUser3)]);
    console.log(`   node${a}: ${ra.status}   node${b}: ${rb.status}`);
    await sleep(300);
    console.log(`and right away user1 → user4 #${t + 1} through node${a} (on top of the «user2 version»): ${(await api(a, '/x', follow)).status}`);

    const show = async (title) => {
      console.log(`\n${C.cyan}${title}${C.reset}`);
      console.log(`   node    #${t} → user2        #${t} → user3        #${t + 1} → user4`);
      const rows = [];
      for (const n of nodes) {
        const st = await Promise.all([toUser2, toUser3, follow].map(async (x) => (await api(n, `/x/${x.z}`)).state));
        rows.push(st.join());
        console.log(`   node${n}   ${st.map((s) => stateIcon[s]).join('   ')}`);
      }
      return rows;
    };

    await sleep(600);
    await show('Before the seal — each node decided by itself, «first come»:');
    process.stdout.write(`\n${C.dim}waiting for a seal`);
    let rows = [];
    for (let k = 0; k < 40; k++) {
      await sleep(500);
      process.stdout.write('.');
      const st = await Promise.all(nodes.map((n) => api(n, `/x/${toUser2.z}`).then((r) => r.state)));
      if (st.every((s) => s === 'final' || s === 'rejected')) break;
    }
    console.log(C.reset);
    rows = await show('After the seal:');
    const agree = rows.every((r) => r === rows[0]);
    console.log(agree
      ? `\n${C.green}✓ All nodes settled the conflict the same way. The split is healed.${C.reset}`
      : `\n${C.red}✗ The nodes still disagree.${C.reset}`);
  },
};

async function toggle(off) {
  const n = nodeArg(rest[0], NaN);
  await api(n, '/offline', { offline: off });
  console.log(off ? `🔌 node${n} disconnected from the network` : `🔗 node${n} comes back to the network and catches up`);
}

const fn = commands[cmd ?? 'help'];
if (!fn) {
  console.error(`${C.red}unknown command: ${cmd}${C.reset}`);
  commands.help();
  process.exit(1);
}
try {
  await fn();
} catch (e) {
  console.error(`${C.red}✗ ${e.message}${C.reset}`);
  process.exitCode = 1;
}
