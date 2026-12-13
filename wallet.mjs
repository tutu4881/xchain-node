// xchain · wallet.   node wallet.mjs help
//
// Keys are kept encrypted in keystore/<name>.json (password → scrypt → AES-256-GCM).
// The password is typed hidden; without a terminal (scripts, tests) — from the XCHAIN_PASSWORD variable.
// 24 recovery words (or the old 55-character code) — from the XCHAIN_RECOVERY variable or typed hidden.

import { loadConfig, loadWallet, resolveAddress, httpUrl, MAX_NODES, keystore, allNames, listValidatorKeys, resolveValidator } from './src/common.mjs';
import { newEntropy, fromRecoveryCode, toRecoveryCode, MIN_PASSWORD } from './src/keystore.mjs';
import { toWords, fromWords, looksLikeWords } from './src/words.mjs';
import { Keypair, addressOf } from './src/crypto.mjs';
import { makeProposal, makeBallot, CHANGEABLE } from './src/gov.mjs';
import { makeGuard, checkGuard, cosign, makeRecover, addRecoverSig, makeRCancel, toText, fromText, isGuard, isRecover } from './src/guard.mjs';
import { checkX } from './src/x.mjs';

const keypairOk = (entropy, address) => new Keypair('check', entropy).address === address;
import { buildX } from './src/lattice.mjs';
import { makeUndo } from './src/undo.mjs';
import { makeProfile } from './src/profile.mjs';
import { xpc, parseXpc, fmtDuration } from './src/params.mjs';
import { pickUnits } from './src/nickops.mjs';
import { normalizeNick, makeOffer } from './src/nick.mjs';
import { buildClaim, buildBuy, offerToText, offerFromText } from './src/nickops.mjs';
import { verifyProof } from './src/light.mjs';
import { parse, fmt, normalize } from './src/ranges.mjs';

const argv = process.argv.slice(2);
const flags = {};
const args = [];
for (let k = 0; k < argv.length; k++) {
  if (argv[k] === '--allow-pending') flags['allow-pending'] = true;
  else if (argv[k] === '--ask-co') flags['ask-co'] = true;
  else if (argv[k].startsWith('--')) flags[argv[k].slice(2)] = argv[++k];
  else args.push(argv[k]);
}
const [cmd, ...rest] = args;

const C = { dim: '\x1b[2m', red: '\x1b[31m', green: '\x1b[32m', yellow: '\x1b[33m', cyan: '\x1b[36m', bold: '\x1b[1m', reset: '\x1b[0m' };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const nodeArg = () => {
  const n = Number(flags.node ?? 1);
  if (!Number.isInteger(n) || n < 1 || n > MAX_NODES) throw new Error(`--node 1..${MAX_NODES}`);
  return n;
};
const nameOf = (addr) => allNames().find((w) => w.address === addr)?.name ?? addr.slice(0, 10) + '…';
const validatorLabel = (pub) => listValidatorKeys().find((v) => v.pub === pub)?.name ?? `v:${pub.slice(0, 8)}`;

async function api(n, path, body) {
  let r;
  const once = () => fetch(httpUrl(n) + path, body
    ? { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) }
    : { signal: AbortSignal.timeout(3000) });
  try {
    r = await once();
  } catch {
    // After long work (a short nick) the server may have closed the old connection — try again with a new one.
    try { r = await once(); } catch { throw new Error(`node${n} does not answer. Is the node running? (docker logs xchain, or node node.mjs 1)`); }
  }
  const data = await r.json();
  if (!r.ok && !data.status) throw new Error(data.error ?? `HTTP ${r.status}`);
  return data;
}

async function workNow(n) {
  try { return (await api(n, '/work')).bits; } catch { return loadConfig().work; }
}

async function aliveNodes() {
  const out = [];
  await Promise.all(Array.from({ length: MAX_NODES }, (_, k) => k + 1).map(async (n) => {
    try { await api(n, '/config'); out.push(n); } catch { /* not running */ }
  }));
  return out.sort((a, b) => a - b);
}

// ───────────── hidden input ─────────────

function askHidden(question, envName = 'XCHAIN_PASSWORD') {
  if (!process.stdin.isTTY) return Promise.reject(new Error(`no terminal for hidden input: run it in a terminal (docker exec -it …) or set ${envName}`));
  return new Promise((resolve) => {
    const stdin = process.stdin;
    process.stdout.write(question);
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding('utf8');
    let buf = '';
    const onData = (chunk) => {
      for (const ch of chunk) {
        if (ch === '\r' || ch === '\n' || ch === '\u0004') {
          stdin.setRawMode(false);
          stdin.pause();
          stdin.off('data', onData);
          process.stdout.write('\n');
          return resolve(buf);
        }
        if (ch === '\u0003') { process.stdout.write('\n'); process.exit(130); }
        if (ch === '\u007f' || ch === '\b') buf = buf.slice(0, -1);
        else buf += ch;
      }
    };
    stdin.on('data', onData);
  });
}

// Password for an existing wallet: first check the wallet exists, then ask.
async function unlock(name) {
  keystore.info(name);
  return keystore.unlock(name, await password(`Password for «${name}»: `));
}

async function password(question, { confirm = false } = {}) {
  if (process.env.XCHAIN_PASSWORD) return process.env.XCHAIN_PASSWORD;
  const p = await askHidden(question);
  if (confirm && (await askHidden('Again: ')) !== p) throw new Error('the passwords do not match');
  return p;
}

async function recoveryCode() {
  if (process.env.XCHAIN_RECOVERY) return process.env.XCHAIN_RECOVERY;
  return askHidden('24 words (separated by spaces): ', 'XCHAIN_RECOVERY');
}

// 24 words or the old code → secret. Fixes one typo in a word by itself and says so.
function entropyFromRecovery(text) {
  if (!looksLikeWords(text)) return fromRecoveryCode(text);
  const { entropy, fixed } = fromWords(text);
  for (const f of fixed) console.log(`${C.yellow}  fixed a typo: word #${f.at} «${f.was}» → «${f.now}»${C.reset}`);
  return entropy;
}

function showWords(entropy) {
  const w = toWords(entropy);
  const rows = [0, 6, 12, 18].map((s) => w.slice(s, s + 6).map((x, i) => `${String(s + i + 1).padStart(2)}. ${x}`).join('   ')).join('\n      ');
  console.log(`
${C.yellow}${C.bold}  24 RECOVERY WORDS — write them on paper in order and hide them:${C.reset}

      ${C.bold}${rows}${C.reset}

${C.yellow}  • whoever has these words has the wallet (no password needed)
  • a typo in one letter is fixed automatically; swapped words are detected
  • lose both the words and the password and only a guardian you set (node wallet.mjs guard …) can recover the XPC
  • do not photograph them, send them in messengers or store them in the cloud${C.reset}
`);
}

// ───────────── amounts ─────────────

// «2.5» — an amount in XPC (the wallet picks the units), «#1-100» — specific unit numbers.
function amountArg(pool, arg) {
  const s = String(arg);
  if (s.startsWith('#')) return parse(s.slice(1));
  const units = parseXpc(s);
  const r = pickUnits(pool, units);
  if (!r) throw new Error(`not enough: need ${xpc(units)}, have ${xpc(pool.reduce((a, u) => a + u.ranges.reduce((s2, [x, y]) => s2 + y - x + 1, 0), 0))}`);
  return r;
}

// ───────────── balance ─────────────

async function accountOf(n, who) {
  return api(n, `/account/${resolveAddress(who)}`);
}

function printBalance(who, acc) {
  const confirmed = normalize(acc.unspent.filter((u) => u.final && !u.lock && !u.maturing).flatMap((u) => u.ranges));
  const locked = acc.unspent.filter((u) => u.lock);
  const maturing = acc.unspent.filter((u) => u.maturing);
  const incoming = acc.unspent.filter((u) => !u.final && !u.lock && !u.maturing);
  const cnt = (r) => r.reduce((s, [a, b]) => s + b - a + 1, 0);
  console.log(`${C.cyan}${who}${C.reset}  ${acc.address}`);
  console.log(`  ${C.green}✓ confirmed${C.reset} (sealed): ${xpc(cnt(confirmed))}`);
  for (const u of locked) {
    console.log(`  staked on ${validatorLabel(u.lock)}: ${xpc(cnt(u.ranges))}${u.final ? '' : ` ${C.yellow}(not sealed yet)${C.reset}`}`);
  }
  for (const u of maturing) {
    console.log(`  ⌛ unbonding: ${xpc(cnt(u.ranges))} — can move in ${fmtDuration(Math.ceil(u.maturesIn / 1000) * 1000)}`);
  }
  if (acc.rewarded) console.log(`  earned in rewards, all time: ${xpc(acc.rewarded)}`);
  for (const u of incoming) {
    const why = u.left > 0 ? `the sender can still undo it — ${Math.ceil(u.left / 1000)} s` : 'window passed, waiting for a seal';
    console.log(`  ${C.yellow}pending${C.reset}: ${xpc(cnt(u.ranges))} from ${u.from} — ${why}`);
  }
  for (const o of acc.outgoing ?? []) {
    console.log(`  ${C.dim}↗ outgoing, not sealed: ${o.text}${o.cancellable ? ` — can be undone for ${Math.ceil(o.left / 1000)} s` : ''}${C.reset}`);
  }
  if (incoming.length) console.log(`  ${C.dim}spend «pending» XPC only after it is sealed${C.reset}`);
}

// ───────────── light client ─────────────

async function verifyToken(t, nodes, cfg) {
  const results = await Promise.all(nodes.map(async (n) => {
    try { return { n, proof: await api(n, `/proof/${t}`) }; } catch (e) { return { n, error: e.message }; }
  }));
  const checked = results.map((r) => ({ ...r, v: r.proof ? verifyProof(r.proof, t, cfg) : { ok: false, error: r.error } }));
  return checked;
}

function printVerify(t, checked, expectOwner) {
  const good = checked.filter((c) => c.v.ok);
  const tips = new Map();
  for (const c of good) tips.set(c.v.tip, [...(tips.get(c.v.tip) ?? []), c.n]);
  const [tip, agree] = [...tips].sort((a, b) => b[1].length - a[1].length)[0] ?? [null, []];
  const v = good.find((c) => c.v.tip === tip)?.v;
  if (!v) {
    console.log(`  ${C.red}#${t}: no node gave a valid proof${C.reset} ${checked.map((c) => `node${c.n}: ${c.v.error}`).join('; ')}`);
    return false;
  }
  const ownerOk = !expectOwner || v.owner === expectOwner;
  console.log(`  ${ownerOk ? C.green + '✓' : C.red + '✗'} #${t}${C.reset}  history ${v.hops} steps · signatures and work ✓ · sealed ${v.sealed}/${v.hops}${v.final ? ' (final)' : ''} · owner ${nameOf(v.owner)} · nodes agree ${agree.length}/${checked.length}`);
  for (const c of checked.filter((x) => !x.v.ok)) console.log(`     ${C.red}node${c.n}: ${c.v.error}${C.reset}`);
  return ownerOk && v.final;
}

// ───────────── commands ─────────────

const commands = {
  help() {
    console.log(`
${C.green}xchain · wallet${C.reset}

  ${C.cyan}node wallet.mjs new${C.reset} alice                   new wallet: password + 24 recovery words (shown once)
  ${C.cyan}node wallet.mjs restore${C.reset} alice               restore from 24 words (on any computer)
  ${C.cyan}node wallet.mjs list${C.reset}                        wallets (without a password only addresses show)
  ${C.cyan}node wallet.mjs words${C.reset} alice                 show the 24 words again (needs the password)

  ${C.cyan}node wallet.mjs balance${C.reset} alice [--node 2]    confirmed / pending (with countdown) / outgoing
  ${C.cyan}node wallet.mjs send${C.reset} alice bob 2.5 [--hold 30] [--allow-pending]   (2.5 XPC; #1-5 = specific units)
                                                by default spends only confirmed XPC
  ${C.cyan}node wallet.mjs undo${C.reset} alice                  undo the last unsealed transfer
  ${C.cyan}node wallet.mjs profile${C.reset} alice [--name "Alice"] [--bio "…"]
  ${C.cyan}node wallet.mjs nick claim${C.reset} alice alice      claim a nick: 1 XPC to the network wallet, first come
  ${C.cyan}node wallet.mjs nick offer${C.reset} alice alice --price 50 [--to bob] [--give x]
  ${C.cyan}node wallet.mjs nick buy${C.reset} bob alice --offer <line from the seller>
                                                the recipient in send can be an @nick
  ${C.cyan}node wallet.mjs stake${C.reset} alice node5 100       lock XPC on a validator (gives it weight)
  ${C.cyan}node wallet.mjs unstake${C.reset} alice 100           unlock back to yourself
  guardians:
  ${C.cyan}node wallet.mjs guard set${C.reset} alice --guardians bob,carol --threshold 2 --limit 100 [--ask-co]
  ${C.cyan}node wallet.mjs guard show${C.reset} alice
  ${C.cyan}node wallet.mjs send${C.reset} alice dave 500 --ask-co       transfer over the limit: a line for the guardian
  ${C.cyan}node wallet.mjs cosign${C.reset} bob <line>               the guardian adds the second signature and sends
  ${C.cyan}node wallet.mjs recover start${C.reset} bob --account alice --to <new address>
  ${C.cyan}node wallet.mjs recover sign${C.reset} carol <line>         guardians in turn; recovery happens after 7 days
  ${C.cyan}node wallet.mjs recover cancel${C.reset} alice              the owner cancels someone else's request
  voting (weight = your stake):
  ${C.cyan}node wallet.mjs gov list${C.reset}
  ${C.cyan}node wallet.mjs gov propose${C.reset} alice --title "…" --set nickFee=2,epochMs=3h
  ${C.cyan}node wallet.mjs gov vote${C.reset} alice <start of z> yes|no|abstain
  ${C.cyan}node wallet.mjs verify${C.reset} alice [--token 7]    light client: check your token history yourself

  ${C.cyan}node wallet.mjs selftest${C.reset}                    check everything (needs a running local test network)

  ${C.dim}Passwords are typed hidden. For scripts: XCHAIN_PASSWORD, XCHAIN_RECOVERY.${C.reset}
`);
  },

  async new() {
    const [name] = rest;
    if (!name) throw new Error('example: node wallet.mjs new alice');
    if (keystore.has(name)) throw new Error(`wallet «${name}» already exists`);
    const pass = await password(`Password (at least ${MIN_PASSWORD} characters): `, { confirm: true });
    const entropy = newEntropy();
    const { address } = keystore.create(name, entropy, pass);
    console.log(`${C.green}✓ wallet «${name}» created${C.reset}  ${address}`);
    console.log(`${C.dim}  file: keystore/${name}.json (encrypted)${C.reset}`);
    showWords(entropy);
  },

  async restore() {
    const [name] = rest;
    if (!name) throw new Error('example: node wallet.mjs restore alice');
    const entropy = entropyFromRecovery(await recoveryCode());
    const pass = await password(`New password (at least ${MIN_PASSWORD} characters): `, { confirm: true });
    const { address } = keystore.create(name, entropy, pass, { overwrite: flags.force === 'yes' });
    console.log(`${C.green}✓ wallet «${name}» restored${C.reset}  ${address}`);
  },

  list() {
    const ws = keystore.list();
    if (!ws.length) return console.log('no wallets yet: node wallet.mjs new <name>');
    for (const w of ws) console.log(`  ${C.cyan}${w.name.padEnd(12)}${C.reset} ${w.address}`);
  },

  async code() { await commands.words(); }, // the old command name

  async words() {
    const [name] = rest;
    if (!name) throw new Error('example: node wallet.mjs words alice');
    const { entropy } = await unlock(name);
    showWords(entropy);
  },

  async balance() {
    const [who] = rest;
    if (!who) throw new Error('example: node wallet.mjs balance alice');
    printBalance(who, await accountOf(nodeArg(), who));
  },

  async send() {
    const [name, to, tokens] = rest;
    if (!name || !to || !tokens) throw new Error('example: node wallet.mjs send alice bob 2.5');
    const n = nodeArg();
    const cfg = loadConfig();
    let toAddr;
    if (!to.startsWith('@')) { try { toAddr = resolveAddress(to); } catch { /* maybe a nick without «@» */ } }
    if (!toAddr) toAddr = (await api(n, `/nick/${encodeURIComponent(normalizeNick(to))}`)).address;
    const { kp } = await unlock(name);
    const acc = await api(n, `/account/${kp.address}`);
    const unspent = flags['allow-pending'] ? acc.unspent : acc.unspent.filter((u) => u.final);
    const wanted = amountArg(unspent.filter((u) => !u.lock && !u.maturing), tokens);
    const holdMs = Math.round(1000 * Number(flags.hold ?? (cfg.defaultHold ?? 0) / 1000));
    let x;
    try {
      x = buildX(kp, { net: cfg.genesis.z, work: await workNow(n), head: acc.head, unspent }, toAddr, wanted, { hold: holdMs });
    } catch (e) {
      const pendingHas = acc.unspent.some((u) => !u.final);
      throw new Error(e.message + (pendingHas && !flags['allow-pending'] ? ' (among confirmed XPC; «pending» only with --allow-pending)' : ''));
    }
    if (flags['ask-co'] !== undefined) {
      console.log(`${C.yellow}you signed the transfer but it is not sent.${C.reset} Give this line to your guardian to sign and send:\n  node wallet.mjs cosign <guardian> ${toText(x)}`);
      return;
    }
    let r = await api(n, '/x', x);
    if (r.need) {
      // The network just became busy — compute again with the work the node asks for.
      console.log(`${C.yellow}the network is busy: computing ${r.need} bits${C.reset}`);
      x = buildX(kp, { net: cfg.genesis.z, work: r.need, head: acc.head, unspent }, toAddr, wanted, { hold: holdMs });
      r = await api(n, '/x', x);
    }
    if (r.status !== 'ok') throw new Error(`${r.status}: ${r.error ?? ''}${/second signature/.test(r.error ?? '') ? ' — add --ask-co and give the line to your guardian' : ''}`);
    console.log(`${C.green}✓ sent${C.reset} ${name} → ${nameOf(toAddr)}  ${xpc(wanted.reduce((s, [a, b]) => s + b - a + 1, 0))}`);
    console.log(holdMs ? `  ↩ can be undone for ${holdMs / 1000} s: node wallet.mjs undo ${name}` : '  instant: cannot be undone');
  },

  // Stake: lock your confirmed tokens on a validator (stake can also be moved from another one).
  async stake() {
    const [name, validator, tokens] = rest;
    if (!name || !validator || !tokens) throw new Error('example: node wallet.mjs stake alice node1 1000');
    const n = nodeArg();
    const cfg = loadConfig();
    const pub = resolveValidator(validator);
    const { kp } = await unlock(name);
    const acc = await api(n, `/account/${kp.address}`);
    const ranges = amountArg(acc.unspent.filter((u) => u.final && !u.lock && !u.maturing), tokens);
    const x = buildX(kp, { net: cfg.genesis.z, work: await workNow(n), head: acc.head, unspent: acc.unspent.filter((u) => u.final) }, kp.address, ranges, { lock: pub, source: 'any' });
    const r = await api(n, '/x', x);
    if (r.status !== 'ok') throw new Error(`${r.status}: ${r.error ?? ''}`);
    console.log(`${C.green}staked${C.reset} ${xpc(ranges.reduce((s, [a, b]) => s + b - a + 1, 0))} on ${validator} — weight changes from the next epoch (an epoch is ${fmtDuration(cfg.rules.epochMs)})`);
    console.log(`  ${C.dim}staked XPC cannot be sent; to get it back: node wallet.mjs unstake ${name} ${tokens}${C.reset}`);
  },

  async unstake() {
    const [name, tokens] = rest;
    if (!name || !tokens) throw new Error('example: node wallet.mjs unstake alice 100');
    const n = nodeArg();
    const cfg = loadConfig();
    const { kp } = await unlock(name);
    const acc = await api(n, `/account/${kp.address}`);
    const ranges = amountArg(acc.unspent.filter((u) => u.final && u.lock), tokens);
    const x = buildX(kp, { net: cfg.genesis.z, work: await workNow(n), head: acc.head, unspent: acc.unspent }, kp.address, ranges, { source: 'locked' });
    const r = await api(n, '/x', x);
    if (r.status !== 'ok') throw new Error(`${r.status}: ${r.error ?? ''}`);
    console.log(`${C.green}unstaked${C.reset} ${xpc(ranges.reduce((s, [a, b]) => s + b - a + 1, 0))} — it can move ${fmtDuration(cfg.rules.unbondMs)} after the seal`);
  },

  async profile() {
    const [name] = rest;
    if (!name) throw new Error('example: node wallet.mjs profile alice --name "Alice" --bio "…"');
    const n = nodeArg();
    const cfg = loadConfig();
    const { kp } = await unlock(name);
    const v = await api(n, `/profile/${kp.address}`);
    const last = [v.profile, ...v.pending].filter(Boolean).sort((a, b) => b.n - a.n)[0];
    const commission = flags.commission !== undefined ? Number(flags.commission) : last?.commission ?? null;
    if (commission !== null && (!Number.isInteger(commission) || commission < 0 || commission > cfg.rules.maxCommission)) throw new Error(`--commission is 0 to ${cfg.rules.maxCommission}`);
    const p = makeProfile(kp, { net: cfg.genesis.z, n: (last?.n ?? 0) + 1, name: flags.name ?? last?.name ?? '', bio: flags.bio ?? last?.bio ?? '', commission }, cfg.work);
    const r = await api(n, '/x', p);
    if (r.status !== 'ok') throw new Error(r.error ?? r.status);
    console.log(`${C.green}profile${C.reset}: «${p.name}» — takes effect once sealed`);
    console.log(`  ${C.dim}everything in a profile is public and stays in the chain's history forever${C.reset}`);
  },

  // nick claim alice alice · nick offer alice alice --price 50 [--to bob] [--give x] [--hours 24] · nick buy bob alice --offer <line>
  async nick() {
    const [sub, name, nick] = rest;
    if (!sub || !name || !nick) throw new Error('example: node wallet.mjs nick claim alice alice  |  nick offer alice alice --price 50  |  nick buy bob alice --offer <line>');
    const n = nodeArg();
    const cfg = loadConfig();
    const { kp } = await unlock(name);
    const acc = await api(n, `/account/${kp.address}`);
    if (sub === 'claim') {
      const taken = await api(n, `/nick/${normalizeNick(nick)}`).catch(() => null);
      if (taken) throw new Error(`@${normalizeNick(nick)} is already taken`);
      const { x, work, ms } = buildClaim(kp, cfg, acc, nick, await workNow(n));
      const r = await api(n, '/x', x);
      if (r.status !== 'ok') throw new Error(r.error ?? r.status);
      console.log(`${C.green}claiming @${x.nick.name}${C.reset} — ${xpc(cfg.rules.nickFee)} to the network wallet · work ${work} bits, ${(ms / 1000).toFixed(1)} s`);
      return;
    }
    if (sub === 'offer') {
      const price = parseXpc(flags.price ?? '');
      if (price < 1) throw new Error('--price is an amount of XPC above 0');
      const buyer = flags.to ? (flags.to.startsWith('@') ? (await api(n, `/nick/${encodeURIComponent(normalizeNick(flags.to))}`)).address : resolveAddress(flags.to)) : null;
      const ver = (await api(n, `/nick/${normalizeNick(nick)}`)).ver;
      const offer = makeOffer(kp, { net: cfg.genesis.z, ver, name: nick, price, give: flags.give ?? null, buyer, expires: Date.now() + Math.min(cfg.rules.offerMaxMs, Math.round(86_400_000 * Number(flags.days ?? 14))) });
      console.log(`${C.green}offer signed${C.reset}: @${offer.name} for ${xpc(price)} (the network takes ${cfg.rules.nickSalePermille / 10}%)${offer.give ? ` + @${offer.give}` : ''}. Give the buyer this line:\n${offerToText(offer)}`);
      return;
    }
    if (sub === 'buy') {
      if (!flags.offer) throw new Error('--offer <line from the seller> is needed');
      const offer = offerFromText(flags.offer);
      if (offer.name !== normalizeNick(nick)) throw new Error(`the offer is for @${offer.name}, not @${normalizeNick(nick)}`);
      const { x } = buildBuy(kp, cfg, acc, offer, await workNow(n));
      const r = await api(n, '/x', x);
      if (r.status !== 'ok') throw new Error(r.error ?? r.status);
      console.log(`${C.green}buying @${offer.name} for ${xpc(offer.price)}${C.reset} — the nick and XPC move together once sealed`);
      return;
    }
    throw new Error(`unknown action: ${sub} (claim | offer | buy)`);
  },

  // Account protection: guardians, how many signatures for recovery, the daily limit.
  async guard() {
    const [sub, name] = rest;
    if (!sub || !name) throw new Error('example: node wallet.mjs guard set alice --guardians bob,carol --threshold 2 --limit 100  |  guard show alice');
    const n = nodeArg();
    const cfg = loadConfig();
    if (sub === 'show') {
      const g = await api(n, `/guard/${resolveAddress(name)}`);
      if (!g.guard) console.log(`  ${C.dim}no protection set${C.reset}`);
      else console.log(`  guardians: ${g.guard.guardians.map((x) => nameOf(x.address)).join(', ') || '—'} · ${g.guard.threshold} to recover · limit ${g.guard.limit === null ? 'none' : xpc(g.guard.limit) + '/day'} · sent today ${xpc(g.sentToday)}`);
      if (g.pending) console.log(`  ${C.yellow}a delayed change without a guardian's signature takes effect ${new Date(g.pending.at).toLocaleString('en-GB')}. If it was not you, your key is stolen: ask a guardian to sign the protection back.${C.reset}`);
      if (g.recovery) console.log(`  ${C.yellow}guardians ask to move everything to ${g.recovery.toName} (${new Date(g.recovery.at).toLocaleString('en-GB')}). If you did not lose access: node wallet.mjs recover cancel ${name}${C.reset}`);
      if (g.guarding.length) console.log(`  ${C.dim}you are a guardian for: ${g.guarding.map((x) => x.name).join(', ')}${C.reset}`);
      return;
    }
    if (sub !== 'set') throw new Error('guard set | guard show');
    const { kp } = await unlock(name);
    const cur = await api(n, `/guard/${kp.address}`);
    const guardians = (flags.guardians ? String(flags.guardians).split(',').filter(Boolean) : []).map((g) => g.trim().startsWith('x') && g.trim().length === 49 ? g.trim() : resolveAddress(g.trim()));
    const threshold = guardians.length ? Number(flags.threshold ?? Math.min(2, guardians.length)) : 0;
    const limit = flags.limit !== undefined ? parseXpc(flags.limit) : null;
    const g = makeGuard(kp, { net: cfg.genesis.z, n: Math.max(cur.guard?.n ?? 0, cur.pending?.n ?? 0) + 1, guardians, threshold, limit }, cfg.work);
    if (flags['ask-co'] !== undefined) {
      console.log(`${C.yellow}you signed the protection change.${C.reset} For it to apply at once, give this line to a guardian:\n  node wallet.mjs cosign <guardian> ${toText(g)}`);
      return;
    }
    const r = await api(n, '/x', g);
    if (r.status !== 'ok') throw new Error(r.error ?? r.status);
    const later = cur.guard && cur.guard.guardians.length;
    console.log(`${C.green}protection updated${C.reset}${later ? ` — ${C.yellow}protection already existed and no guardian signed, so the change applies in ${fmtDuration(cfg.rules.guardDelayMs)}${C.reset} (with a guardian's signature at once: --ask-co)` : ' — takes effect once sealed'}`);
  },

  // A guardian adds the second signature to a transfer or a protection change — and sends it to the network.
  async cosign() {
    const [name, text] = rest;
    if (!name || !text) throw new Error('example: node wallet.mjs cosign bob <line from the owner>');
    const n = nodeArg();
    const o = fromText(text);
    const kind = isGuard(o) ? 'guard' : Array.isArray(o.moves) ? 'x' : null;
    if (!kind) throw new Error('this is neither a transfer nor a protection change');
    // The line comes from somebody else: what is shown below must be exactly what gets signed (z is its hash).
    if (kind === 'x') checkX(o, 0); else checkGuard(o, 0);
    if (o.net !== loadConfig().genesis.z) throw new Error('this line is from another network');
    const owner = addressOf(o.from);
    if (kind === 'x' && o.nick) console.log(`  ${C.yellow}with a nick action: ${o.nick.op === 'buy' ? `buys @${o.nick.offer?.name}` : `${String(o.nick.op)} @${String(o.nick.name ?? '')}`}${C.reset}`);
    if (kind === 'x' && o.lock) console.log(`  staked on ${validatorLabel(o.lock)}`);
    if (kind === 'x' && o.memo) console.log(`  memo: ${o.memo}`);
    console.log(kind === 'x'
      ? `  ${nameOf(owner)} asks to send ${xpc(o.moves.flatMap((m) => m.ranges).reduce((s, [a, b]) => s + b - a + 1, 0))} to ${nameOf(o.to)}  ${C.dim}${o.to}${C.reset}`
      : `  ${nameOf(owner)} wants to change protection: guardians ${o.guardians.map(nameOf).join(', ') || '—'}, limit ${o.limit === null ? 'none' : xpc(o.limit)}`);
    const { kp } = await unlock(name);
    const r = await api(n, '/x', { ...o, co: cosign(kp, kind, o.z) });
    if (r.status !== 'ok') throw new Error(r.error ?? r.status);
    console.log(`${C.green}signed and sent${C.reset}`);
  },

  // Recovery: guardians add signatures in turn (recover sign), the owner can cancel (recover cancel).
  async recover() {
    const [sub, name, text] = rest;
    const n = nodeArg();
    const cfg = loadConfig();
    if (sub === 'start' || sub === 'sign') {
      if (!name) throw new Error('example: node wallet.mjs recover start bob --account alice --to x…  |  recover sign carol <line>');
      let r = sub === 'start'
        ? makeRecover({ net: cfg.genesis.z, account: resolveAddress(flags.account), to: resolveAddress(flags.to) }, cfg.work)
        : fromText(text);
      if (!isRecover(r)) throw new Error('this is not a recovery request');
      if (r.net !== cfg.genesis.z) throw new Error('this request is from another network');
      console.log(`  this signature helps move EVERYTHING of ${C.yellow}${nameOf(r.account)}${C.reset} ${C.dim}${r.account}${C.reset}\n  to ${C.yellow}${nameOf(r.to)}${C.reset} ${C.dim}${r.to}${C.reset}\n  ${C.dim}ask the owner in person or by phone before you sign${C.reset}`);
      const { kp } = await unlock(name);
      r = addRecoverSig(r, kp);
      const g = await api(n, `/guard/${r.account}`);
      const need = g.guard?.threshold ?? 0;
      if (r.sigs.length < need) {
        console.log(`${C.yellow}signed (${r.sigs.length} of ${need}).${C.reset} Pass it to the next guardian:\n  node wallet.mjs recover sign <guardian> ${toText(r)}`);
        return;
      }
      const res = await api(n, '/x', r);
      if (res.status !== 'ok') throw new Error(res.error ?? res.status);
      console.log(`${C.green}request sent${C.reset}: everything from ${nameOf(r.account)} moves to ${nameOf(r.to)} ${fmtDuration(cfg.rules.recoverDelayMs)} after the seal unless the owner cancels`);
      return;
    }
    if (sub === 'cancel') {
      const { kp } = await unlock(name);
      const g = await api(n, `/guard/${kp.address}`);
      if (!g.recovery) throw new Error('there is no recovery request');
      const res = await api(n, '/x', makeRCancel(kp, { net: cfg.genesis.z, target: g.recovery.z }, cfg.work));
      if (res.status !== 'ok') throw new Error(res.error ?? res.status);
      console.log(`${C.green}recovery request cancelled${C.reset}`);
      return;
    }
    throw new Error('recover start | recover sign | recover cancel');
  },

  // Voting: gov list · gov propose alice --title "…" --set nickFee=2 · gov vote alice <z> yes|no|abstain
  async gov() {
    const [sub, name, zp, choice] = rest;
    const n = nodeArg();
    const cfg = loadConfig();
    const g = await api(n, '/gov');
    if (!sub || sub === 'list') {
      console.log(`network protocol version ${g.netVersion}${g.outdated ? ` ${C.red}— this node is outdated${C.reset}` : ''} · quorum ${g.rules.quorumPct}% of stake · «yes» > 2/3`);
      for (const p of g.proposals) {
        const pct = (x) => (p.tally.total ? Math.round((x * 100) / p.tally.total) : 0);
        console.log(`  ${C.cyan}${p.z.slice(0, 8)}${C.reset} «${p.title}» — ${p.status} · yes ${pct(p.tally.yes)}% · no ${pct(p.tally.no)}%${p.status === 'voting' ? ` · ${Math.ceil(p.leftMs / 1000)} s left` : ''}`);
      }
      return;
    }
    if (!name) throw new Error('example: node wallet.mjs gov vote alice 1a2b3c yes');
    const { kp } = await unlock(name);
    if (sub === 'propose') {
      const changes = {};
      for (const pair of String(flags.set ?? '').split(',').filter(Boolean)) {
        const [k, v] = pair.split('=').map((s) => s.trim());
        const c = CHANGEABLE[k];
        if (!c) throw new Error(`«${k}» cannot be changed by a vote`);
        const m = String(v).match(/^(\d+(?:\.\d+)?)(s|m|h|d)$/);
        changes[k] = c.kind === 'time' ? Math.round(Number(m?.[1]) * { s: 1e3, m: 6e4, h: 36e5, d: 864e5 }[m?.[2]]) : c.kind === 'xpc' ? parseXpc(v) : Number(v);
      }
      const p = makeProposal(kp, { net: cfg.genesis.z, title: flags.title ?? '', changes, version: flags.version ? Number(flags.version) : null }, await workNow(n));
      const r = await api(n, '/x', p);
      if (r.status !== 'ok') throw new Error(r.error ?? r.status);
      return console.log(`${C.green}proposal sent${C.reset}: ${p.z.slice(0, 8)}`);
    }
    if (sub === 'vote') {
      const p = g.proposals.find((x) => x.z.startsWith(zp ?? '-'));
      if (!p) throw new Error('no such proposal (node wallet.mjs gov list)');
      const r = await api(n, '/x', makeBallot(kp, { net: cfg.genesis.z, proposal: p.z, choice }, await workNow(n)));
      if (r.status !== 'ok') throw new Error(r.error ?? r.status);
      return console.log(`${C.green}vote accepted${C.reset} — you can change it until voting ends`);
    }
    throw new Error('gov list | gov propose | gov vote');
  },

  async undo() {
    const [name, prefix] = rest;
    if (!name) throw new Error('example: node wallet.mjs undo alice');
    const n = nodeArg();
    const cfg = loadConfig();
    const { kp } = await unlock(name);
    const list = await api(n, `/pending/${kp.address}`);
    const target = prefix ? list.find((p) => p.z.startsWith(prefix)) : list.find((p) => p.cancellable);
    if (!target) throw new Error('no transfer can still be undone');
    const r = await api(n, '/x', makeUndo(kp, { net: cfg.genesis.z, target: target.z }, cfg.work));
    if (r.status !== 'ok') throw new Error(r.error ?? r.status);
    console.log(`${C.green}↩ undone:${C.reset} ${target.text}${r.cascade ? ` (+ ${r.cascade} actions built on it)` : ''}`);
  },

  async verify() {
    const [who] = rest;
    if (!who) throw new Error('example: node wallet.mjs verify alice');
    const cfg = loadConfig();
    const nodes = await aliveNodes();
    if (!nodes.length) throw new Error('no node answers');
    const address = resolveAddress(who);
    let tokens;
    if (flags.token) tokens = [Number(flags.token)];
    else {
      const acc = await api(nodes[0], `/account/${address}`);
      tokens = [...new Set(acc.unspent.flatMap((u) => u.ranges.flatMap(([a, b]) => (a === b ? [a] : [a, b]))))].slice(0, 12);
    }
    if (!tokens.length) return console.log(`${who} has no XPC`);
    console.log(`${C.dim}Checking myself: the wallet knows only the genesis and the starting validators; later sets come from signed seals; nodes are not trusted.${C.reset}`);
    let all = true;
    for (const t of tokens) all = printVerify(t, await verifyToken(t, nodes, cfg), address) && all;
    console.log(all ? `${C.green}✓ every checked token really belongs to ${who} and is sealed${C.reset}` : `${C.yellow}not everything is confirmed (see above)${C.reset}`);
  },

  // ───────────── self-check ─────────────
  async selftest() {
    const cfg = loadConfig();
    const nodes = await aliveNodes();
    if (nodes.length < 2) throw new Error('a running network is needed (node cli.mjs net)');
    const [a, b] = [nodes[0], nodes[nodes.length - 1]];
    const PASS = 'correct horse battery 1';
    const step = (t) => console.log(`\n${C.green}${t}${C.reset}`);
    const waitFinal = async (who, t, ms = 40_000) => {
      const t0 = Date.now();
      while (Date.now() - t0 < ms) {
        const acc = await accountOf(a, who);
        if (acc.unspent.some((u) => u.final && u.ranges.some(([lo, hi]) => lo <= t && t <= hi))) return true;
        await sleep(700);
      }
      return false;
    };
    for (const n of ['demo-alice', 'demo-bob']) keystore.remove(n);

    step('1) New wallet demo-alice');
    const alice = keystore.create('demo-alice', newEntropy(), PASS);
    console.log(`   address ${alice.address}`);
    const aliceWords = toWords(fromRecoveryCode(alice.code));
    console.log(`   24 words: ${aliceWords.join(' ')}`);
    const fileText = JSON.stringify(keystore.info('demo-alice'));
    console.log(`   the file holds neither the key nor the words in plain text: ${!aliceWords.some((w) => fileText.includes(w)) && !fileText.includes('PRIVATE') ? 'yes' : 'NO'}`);
    const bob = keystore.create('demo-bob', newEntropy(), PASS);

    step('2) user1 sends demo-alice two tokens with a 6 s undo window');
    const u1 = loadWallet('user1');
    const acc1 = await api(a, `/account/${u1.address}`);
    const own = normalize(acc1.unspent.filter((u) => u.final && !u.lock).flatMap((u) => u.ranges));
    const r0 = own.find(([lo, hi]) => hi > lo);
    if (!r0) throw new Error('user1 has no two confirmed tokens in a row');
    const t1 = r0[0];
    const range = [[t1, t1 + 1]];
    const x = buildX(u1, { net: cfg.genesis.z, work: cfg.work, head: acc1.head, unspent: acc1.unspent.filter((u) => u.final) }, alice.address, range, { hold: 6000 });
    console.log(`   ${(await api(a, '/x', x)).status} (tokens ${fmt(range)})`);
    await sleep(600);
    printBalance('demo-alice', await accountOf(b, 'demo-alice'));

    step('3) demo-alice tries to spend «pending» without --allow-pending');
    try {
      const { kp } = keystore.unlock('demo-alice', PASS);
      const acc = await api(a, `/account/${kp.address}`);
      buildX(kp, { net: cfg.genesis.z, work: cfg.work, head: acc.head, unspent: acc.unspent.filter((u) => u.final) }, bob.address, [[t1, t1]]);
      console.log(`   ${C.red}NOT stopped${C.reset}`);
    } catch (e) {
      console.log(`   ${C.green}the wallet refused:${C.reset} ${e.message}`);
    }

    process.stdout.write(`${C.dim}   waiting for a seal…${C.reset}`);
    console.log((await waitFinal('demo-alice', t1)) ? ' done' : ' NONE');
    printBalance('demo-alice', await accountOf(b, 'demo-alice'));

    step('4) Wrong password');
    try { keystore.unlock('demo-alice', 'wrong password!'); console.log(`   ${C.red}it opened?!${C.reset}`); } catch (e) { console.log(`   ${C.green}✓${C.reset} ${e.message}`); }

    step('5) demo-alice → demo-bob one token, instantly');
    {
      const { kp } = keystore.unlock('demo-alice', PASS);
      const acc = await api(a, `/account/${kp.address}`);
      const tx = buildX(kp, { net: cfg.genesis.z, work: cfg.work, head: acc.head, unspent: acc.unspent.filter((u) => u.final) }, bob.address, [[t1, t1]], { hold: 0 });
      console.log(`   ${(await api(b, '/x', tx)).status}`);
      process.stdout.write(`${C.dim}   waiting for a seal…${C.reset}`);
      console.log((await waitFinal('demo-bob', t1)) ? ' done' : ' NONE');
    }

    step('6) Lost the wallet file → recovery from 24 words (with a typo in one word)');
    keystore.remove('demo-alice');
    console.log(`   file deleted: ${!keystore.has('demo-alice')}`);
    const typoWords = [...aliceWords];
    typoWords[6] = typoWords[6].slice(0, 2) + (typoWords[6][2] === 'k' ? 'm' : 'k') + typoWords[6].slice(3);
    const restored = keystore.create('demo-alice', entropyFromRecovery(typoWords.join(' ')), 'new password 2');
    console.log(`   restored, same address: ${restored.address === alice.address ? `${C.green}yes${C.reset}` : `${C.red}NO${C.reset}`}`);
    const swapped = [...aliceWords];
    [swapped[3], swapped[4]] = [swapped[4], swapped[3]];
    try { entropyFromRecovery(swapped.join(' ')); console.log(`   ${C.red}swapped words not noticed${C.reset}`); } catch (e) { console.log(`   words #4 and #5 swapped: ${C.green}✓${C.reset} ${e.message}`); }
    console.log(`   the old 55-character code opens it too: ${keypairOk(fromRecoveryCode(alice.code), alice.address) ? `${C.green}yes${C.reset}` : `${C.red}no${C.reset}`}`);
    printBalance('demo-alice', await accountOf(a, 'demo-alice'));

    step('7) Light client: demo-bob checks its token by itself');
    const checked = await verifyToken(t1, nodes, cfg);
    printVerify(t1, checked, bob.address);

    step('8) Forged proofs');
    const proof = structuredClone(checked.find((c) => c.v.ok).proof);
    const fake1 = structuredClone(proof);
    fake1.path[fake1.path.length - 1].to = alice.address;
    console.log(`   owner changed:             ${C.red}${verifyProof(fake1, t1, cfg).error}${C.reset}`);
    const fake2 = structuredClone(proof);
    fake2.seals[fake2.seals.length - 1].votes = fake2.seals[fake2.seals.length - 1].votes.slice(0, 1);
    console.log(`   votes removed from a seal: ${C.red}${verifyProof(fake2, t1, cfg).error}${C.reset}`);
    const fake3 = structuredClone(proof);
    fake3.seals = [];
    const v3 = verifyProof(fake3, t1, cfg);
    console.log(`   seals hidden:              the proof is valid, but ${v3.sealed}/${v3.hops} under seals — the wallet says «not final»`);

    // Test wallets have a known password — do not leave them.
    for (const n of ['demo-alice', 'demo-bob']) keystore.remove(n);
    console.log(`\n${C.dim}test wallets demo-alice, demo-bob deleted${C.reset}`);
  },
};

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
