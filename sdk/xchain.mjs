// xchain SDK — the "skeleton" a website builds on. Browser + Node ≥ 24. Zero dependencies.
//
//   import { Account, XChain, formatXPC, parseXPC } from './xchain.mjs';
//
// Accounts live ONLY on the user's device: the secret never goes to the site or to a node.
// The site sees an address (x…), an optional @nick and signed objects — nothing else.
// Every error is an XChainError with a stable `code` (translate it on the site), see README.md.

import * as C from './xcrypto.mjs';
import * as M from './msg.mjs';

export class XChainError extends Error {
  constructor(code, message, extra = {}) { super(message); this.name = 'XChainError'; this.code = code; Object.assign(this, extra); }
}
const fail = (code, message, extra) => { throw new XChainError(code, message, extra); };

// ───────────── amounts ─────────────
export const UNIT = 1000; // 1 XPC = 1000 units
export function formatXPC(units, { ticker = true } = {}) {
  const neg = units < 0, u = Math.abs(units);
  const frac = String(u % UNIT).padStart(3, '0').replace(/0+$/, '');
  return `${neg ? '-' : ''}${Math.floor(u / UNIT).toLocaleString('en-US')}${frac ? '.' + frac : ''}${ticker ? ' XPC' : ''}`;
}
export function parseXPC(s) {
  const t = String(s ?? '').trim().replace(',', '.');
  if (!/^\d+(\.\d{1,3})?$/.test(t)) fail('INVALID_AMOUNT', 'Amount must be a number of XPC with up to 3 decimals');
  const [w, f = ''] = t.split('.');
  const units = Number(w) * UNIT + Number(f.padEnd(3, '0'));
  if (!Number.isSafeInteger(units) || units < 1) fail('INVALID_AMOUNT', 'Amount must be greater than 0');
  return units;
}

export const isAddress = C.isAddress;
export const NICK_RE = C.NICK_RE;
export const normalizeNick = (s) => String(s ?? '').trim().replace(/^@/, '').toLowerCase();

// ───────────── account (on the device) ─────────────

const LOGIN_PREFIX = 'xchain/login/v1|';
export const loginDigest = (m) => C.hash(LOGIN_PREFIX + C.canon({ kind: m.kind, v: m.v, domain: m.domain, nonce: m.nonce, address: m.address, issuedAt: m.issuedAt }));

export class Account {
  #kp; #entropy; #parts = null;
  static async #from(entropy) {
    const a = new Account();
    a.#entropy = Uint8Array.from(entropy);
    a.#kp = await C.Keypair.fromEntropy(a.#entropy);
    return a;
  }

  /** New account with a fresh random secret. */
  static create() { return Account.#from(C.randomBytes(32)); }

  /** From 24 words. Fixes one typo itself → { account, fixed: [{ at, was, now }] }. */
  static async fromWords(text) {
    let r;
    try { r = C.fromWords(text); } catch (e) { fail('INVALID_WORDS', 'These are not valid xchain words (check order and spelling)', { detail: e.message }); }
    return { account: await Account.#from(r.bytes), fixed: r.fixed };
  }

  /** From any TWO of the three backup parts (each part is 24 words); all three also work. */
  static async fromParts(texts) {
    let e;
    try { e = C.combineParts(texts); } catch (err) {
      if (err.candidates) {
        // parts made by an older version can, rarely, be read two ways: show the addresses, the third part decides
        const addresses = await Promise.all(err.candidates.map(async (c) => (await Account.#from(c)).address));
        fail('AMBIGUOUS_PARTS', 'These two parts fit more than one account. Add the third part, or restore from the 24 words.', { addresses });
      }
      fail('INVALID_PARTS', texts.length > 2 ? 'These parts are not from the same account' : 'Need two different valid parts', { detail: err.message });
    }
    return Account.#from(e);
  }

  /** From an encrypted key file (.xkey — object or its JSON text) and its password. */
  static async fromKeyFile(file, password) {
    let box;
    try { box = typeof file === 'string' ? JSON.parse(file) : file; } catch { fail('NOT_A_KEY_FILE', 'This is not an xchain key file'); }
    if (box?.kind !== 'xchain-key') fail('NOT_A_KEY_FILE', 'This is not an xchain key file');
    let e;
    try { e = await C.unlockSecret(box, password); } catch { fail('BAD_PASSWORD', 'Wrong password (or damaged file)'); }
    return Account.#from(e);
  }

  /** Re-open an account with a hardware-key secret (WebAuthn PRF output, 32 bytes) — see lockWithKey(). */
  static async unlockWithKey(box, secret) {
    let e;
    try { e = await C.unlockSecretRaw(box, secret); } catch { fail('WRONG_KEY', 'This hardware key does not open this account'); }
    return Account.#from(e);
  }

  /** Re-open an account saved on this device with lock(). */
  static async unlock(stored, password) {
    if (stored?.kind !== 'xchain-key') fail('NOT_A_KEY_FILE', 'Nothing saved on this device');
    let e;
    try { e = await C.unlockSecret(stored, password); } catch { fail('BAD_PASSWORD', 'Wrong device password'); }
    return Account.#from(e);
  }

  get address() { return this.#kp.address; }
  get pub() { return this.#kp.pub; }

  // ── backups ──
  /** The 24 words (the master code). */
  words() { return C.toWords(this.#entropy); }
  /** Does the user's answer match? answers: { [index0..23]: 'word' } */
  checkWords(answers) { const w = this.words(); return Object.entries(answers).every(([i, v]) => String(v).trim().toLowerCase() === w[Number(i)]); }
  /** 3 parts, any two restore. Generated once per Account object (random each time otherwise). */
  parts() { return (this.#parts ??= C.splitSecret(this.#entropy)).map((p) => ({ n: p.n, words: [...p.words] })); }
  checkPart(n, answers) { const w = this.parts()[n - 1].words; return Object.entries(answers).every(([i, v]) => String(v).trim().toLowerCase() === w[Number(i)]); }
  /** Encrypted key file for a USB stick → { filename, text }. Password ≥ 10 chars. */
  async keyFile(password) {
    if (String(password).length < 10) fail('WEAK_PASSWORD', 'Key file password must be at least 10 characters');
    return { filename: `xchain-${this.address.slice(1, 9)}.xkey`, text: JSON.stringify(await C.lockSecret(this.#entropy, password, this.address), null, 1) };
  }
  /** Encrypted blob to keep on this device (e.g. localStorage). Password ≥ 8 chars. */
  async lock(password) {
    if (String(password).length < 8) fail('WEAK_PASSWORD', 'Device password must be at least 8 characters');
    return C.lockSecret(this.#entropy, password, this.address);
  }

  /** Encrypt the code with a hardware-key secret (WebAuthn PRF output). The secret never leaves the key. */
  async lockWithKey(secret) {
    if (!secret || secret.length < 32) fail('BAD_KEY_SECRET', 'Hardware key gave no secret');
    return C.lockSecretRaw(this.#entropy, secret, this.address);
  }

  // ── signing ──
  /** Sign-in proof for a site challenge { domain, nonce, issuedAt } (from sdk/server.mjs). */
  async signLogin(challenge) {
    const m = { kind: 'xchain/login', v: 1, domain: String(challenge.domain), nonce: String(challenge.nonce), address: this.address, issuedAt: Number(challenge.issuedAt) };
    return { ...m, pub: this.pub, u: await this.#kp.sign(loginDigest(m)) };
  }
  /** Internal: used by XChain to build transfers. */
  _keypair() { return this.#kp; }
}

// ───────────── chain (talks to nodes) ─────────────

export class XChain {
  /** nodes: node HTTP URLs, tried in order. */
  constructor({ nodes = ['http://127.0.0.1:9101'], timeoutMs = 10_000 } = {}) {
    if (!nodes.length) fail('NO_NODES', 'Give at least one node URL');
    this.nodes = nodes;
    this.timeoutMs = timeoutMs;
    this._info = null;
  }

  async #req(path, body) {
    let last;
    for (const base of this.nodes) {
      try {
        const r = await fetch(base + path, {
          method: body ? 'POST' : 'GET', headers: body ? { 'content-type': 'application/json' } : undefined,
          body: body ? JSON.stringify(body) : undefined, signal: AbortSignal.timeout(this.timeoutMs),
        });
        const j = await r.json();
        if (r.status === 404) return { __notFound: true, ...j };
        if (r.status === 403) { last = new Error(j.error); continue; }
        if (!r.ok && !j.status) { last = new Error(j.error ?? 'HTTP ' + r.status); continue; }
        return j;
      } catch (e) { last = e; }
    }
    fail('NODE_UNAVAILABLE', 'No xchain node answered', { detail: last?.message });
  }

  /** Network facts: { net, ticker, unit, work, feeAddress, nickFee, nickWork, reserved, dev, height }. Cached. */
  async info(refresh = false) {
    if (!this._info || refresh) this._info = await this.#req('/chain');
    return this._info;
  }

  /** Balance & nick: { address, nick, balance, pending, raw } — amounts in units (formatXPC). */
  async account(address) {
    if (!isAddress(address)) fail('INVALID_ADDRESS', 'Address must look like x + 48 hex characters');
    const raw = await this.#req(`/account/${address}`);
    const free = C.freeOf(raw).reduce((s, u) => s + C.count(u.ranges), 0);
    const all = (raw.unspent ?? []).reduce((s, u) => s + C.count(u.ranges), 0);
    return { address, nick: raw.nick ?? null, balance: free, pending: all - free, raw };
  }

  /** Latest activity of an address or @nick (newest first). */
  async history(who, { limit = 50 } = {}) {
    const r = await this.#req(`/history/${encodeURIComponent(who)}?limit=${limit}`);
    if (r.__notFound) fail('NOT_FOUND', 'Unknown address or nick');
    return r.items;
  }

  /** @nick or x… → address. */
  async resolve(who) {
    const s = String(who ?? '').trim();
    if (isAddress(s)) return s;
    const name = normalizeNick(s);
    if (!NICK_RE.test(name)) fail('INVALID_RECIPIENT', 'Recipient must be @nick or an x… address');
    const r = await this.#req(`/nick/${encodeURIComponent(name)}`);
    if (r.__notFound) fail('NICK_NOT_FOUND', `@${name} does not exist`);
    return r.address;
  }

  /** Is a nick free? → { name, status: 'free'|'taken'|'reserved'|'invalid', extraWorkBits, price } */
  async nickStatus(nick) {
    const name = normalizeNick(nick);
    const info = await this.info();
    const base = { name, price: info.nickFee, extraWorkBits: NICK_RE.test(name) ? C.nickExtra(name, info.nickWork) : 0 };
    if (!NICK_RE.test(name)) return { ...base, status: 'invalid' };
    if (C.isReserved(name, info.reserved)) return { ...base, status: 'reserved', owner: info.reservedOwner ?? null };
    const r = await this.#req(`/nick/${encodeURIComponent(name)}`);
    return { ...base, status: r.__notFound ? 'free' : 'taken' };
  }

  async #build(account, to, units, opts) {
    if (opts.memo != null && C.memoProblem?.(opts.memo)) fail('BAD_MEMO', C.memoProblem(opts.memo));
    const kp = account._keypair();
    const info = await this.info();
    const fresh = await this.#req(`/account/${kp.address}`);
    const free = C.freeOf(fresh);
    const have = free.reduce((s, u) => s + C.count(u.ranges), 0);
    if (have < units) fail('INSUFFICIENT_FUNDS', `Need ${formatXPC(units)}, confirmed balance is ${formatXPC(have)}`, { need: units, have });
    let ranges;
    if (opts.pick) {
      // exactly these numbered units (every XPC unit has its own number): they must all be free and yours
      ranges = C.normalize(opts.pick);
      if (C.count(ranges) !== units) fail('BAD_UNITS', `The chosen units count ${C.count(ranges)}, the amount is ${units}`);
    } else {
      try { ranges = C.pickUnits(free, units); } catch { fail('TOO_FRAGMENTED', 'Balance is split into too many pieces; send a part to yourself first'); }
    }
    const work = (await this.#req('/work')).bits + (opts.extraWork ?? 0);
    try {
      return await C.buildX(kp, { net: info.net, work, head: fresh.head, unspent: free }, to, ranges, { hold: opts.hold ?? 0, nick: opts.nick ?? null, memo: opts.memo ?? null, onProgress: opts.onProgress });
    } catch (e) { if (opts.pick) fail('BAD_UNITS', 'Some of the chosen units are not free in this account'); throw e; }
  }

  async #submit(x) {
    const r = await this.#req('/x', x);
    if (r.status === 'ok' || r.status === 'known') return { id: x.z };
    if (r.need) fail('BUSY', 'Network is busy, try again', { detail: r.error });
    fail('REJECTED', 'The network rejected this action', { detail: r.error ?? r.status });
  }

  /** Send XPC. amount: '2.5' (XPC string) or { units }. to: @nick or x…. memo: what the payment is for (≤ 140 chars).
   *  hold: milliseconds the sender can still undo it (up to a day) (an undo window; the recipient gets it after). pick: exactly which
   *  numbered units to send, [[from, to], …] (their count must equal the amount). onProgress(attempts) during work. */
  async send(account, to, amount, { onProgress, hold = 0, memo = null, pick = null } = {}) {
    const units = typeof amount === 'object' ? amount.units : parseXPC(amount);
    const addr = await this.resolve(to);
    if (addr === account.address) fail('SELF_SEND', 'This is your own address');
    return this.#submit(await this.#build(account, addr, units, { onProgress, hold, memo, pick }));
  }

  /** Undo a transfer sent with a hold, while it is not sealed yet. id = the transfer id from send(). */
  async undo(account, id, { onProgress } = {}) {
    const info = await this.info();
    const work = (await this.#req('/work')).bits;
    return this.#submit(await C.buildUndo(account._keypair(), { net: info.net, work, target: id }, { onProgress }));
  }

  /** This account's free numbered units: [{ parent, ranges }] (what pick can choose from). */
  async freeUnits(who) {
    const acc = await this.#req(`/account/${encodeURIComponent(await this.resolve(who))}`);
    return C.freeOf(acc).map((u) => ({ parent: u.parent, ranges: u.ranges }));
  }

  /** Pay an invoice (from parseInvoice): the amount, the address and the memo come from it. */
  async payInvoice(account, invoice, { onProgress } = {}) {
    if (invoice.expires && Date.now() > invoice.expires) fail('EXPIRED', 'This invoice has expired');
    return this.send(account, invoice.to, { units: invoice.units }, { onProgress, memo: invoice.memo });
  }

  /** Payments to an address, newest first. memo: only those with this exact memo (an order number, say). */
  async payments(who, { memo = null, limit = 50 } = {}) {
    const q = new URLSearchParams({ limit: String(limit) });
    if (memo !== null) q.set('memo', memo);
    return (await this.#req(`/payments/${encodeURIComponent(who)}?${q}`)).payments;
  }

  /** Buy a free nick for the network price (1 XPC). Short nicks need more device work. */
  async claimNick(account, nick, { onProgress } = {}) {
    const s = await this.nickStatus(nick);
    if (s.status === 'invalid') fail('INVALID_NICK', 'Nick: a–z, 0–9 and _, up to 32 characters');
    // A reserved nick can only be taken by the network owner (reservedOwner).
    const mine = s.status === 'reserved' && s.owner === account.address && !(await this.#req(`/nick/${encodeURIComponent(s.name)}`)).address;
    if (s.status !== 'free' && !mine) fail(s.status === 'reserved' ? 'NICK_RESERVED' : 'NICK_TAKEN', `@${s.name} is taken`);
    const info = await this.info();
    return this.#submit(await this.#build(account, info.feeAddress, info.nickFee, { nick: { op: 'claim', name: s.name }, extraWork: s.extraWorkBits, onProgress }));
  }

  // ── services & ranks (src/ranks.mjs) ──
  /** Rank and access level of an address or @nick: { address, nick, rank, name, roman, title, level, service } */
  async rank(who) {
    const r = await this.#req(`/rank/${encodeURIComponent(who)}`);
    if (r.__notFound) fail('NOT_FOUND', 'Unknown address or nick');
    return r;
  }
  /** Services: { imperator, services: [...], pending }. status: active | applied | suspended | rejected | closed */
  async services({ status = null } = {}) {
    return this.#req(`/services${status ? `?status=${encodeURIComponent(status)}` : ''}`);
  }
  /** One service with its members. */
  async service(id) {
    const r = await this.#req(`/service/${encodeURIComponent(id)}`);
    if (r.__notFound) fail('NOT_FOUND', 'No such service');
    return r;
  }
  /** Signed rank/service action: op = apply | approve | reject | suspend | restore | close | head | grant | level | revoke | leave | titles | limits | info.
   *  Returns { id } (the action id); for apply, serviceId = id.slice(0, 16). */
  async rankAction(account, op, a = {}, { onProgress } = {}) {
    const info = await this.info();
    const work = (await this.#req('/work')).bits;
    const o = await C.buildRankOp(account._keypair(), { net: info.net, work, op, a }, { onProgress });
    const r = await this.#req('/x', o);
    if (r.status === 'ok' || r.status === 'known') return { id: o.z, serviceId: op === 'apply' ? o.z.slice(0, 16) : a.service ?? null };
    if (r.need) fail('BUSY', 'Network is busy, try again', { detail: r.error });
    fail('REJECTED', r.error ?? 'The network rejected this action', { detail: r.error ?? r.status });
  }

  // ── escrow, service tokens, fair random (src/escrow.mjs, src/tokens.mjs, src/rand.mjs) ──
  async #kindAction(account, kind, op, a, onProgress) {
    const info = await this.info();
    const work = (await this.#req('/work')).bits;
    const o = await C.buildKindOp(account._keypair(), { net: info.net, work, kind, op, a }, { onProgress });
    const r = await this.#req('/x', o);
    if (r.status === 'ok' || r.status === 'known') return { id: o.z };
    if (r.need) fail('BUSY', 'Network is busy, try again', { detail: r.error });
    fail('REJECTED', r.error ?? 'The network rejected this action', { detail: r.error ?? r.status });
  }
  /** Escrow: op = open { to, arbiter, amount (units), until, memo, quiet } | ship { id, note } | dispute { id, note }
   *  | claim { id } | release { id } | refund { id }. The deal id is the id returned by open. */
  async escrow(account, op, a, { onProgress } = {}) { return this.#kindAction(account, 'escrow', op, a, onProgress); }
  async escrowInfo(id) { const r = await this.#req(`/escrow/${id}`); if (r.__notFound) fail('NOT_FOUND', 'No such deal'); return r; }
  async escrowsOf(who) { return (await this.#req(`/escrows/${encodeURIComponent(who)}`)).escrows; }
  /** Token: op = create { symbol, name, decimals, supply, max, mintable } | mint { id, to, amount }
   *  | send { id, to, amount, memo } | burn { id, amount } | freeze { id } | retire { id }. Token id = create id .slice(0, 16).
   *  Anyone with a nick issues a token. From protocol version 3 create locks a refundable deposit (padInfo().deposits.token);
   *  retire — once the issuer holds the whole supply — removes the token and returns the deposit. */
  async token(account, op, a, { onProgress } = {}) {
    const r = await this.#kindAction(account, 'token', op, a, onProgress);
    return op === 'create' ? { ...r, tokenId: r.id.slice(0, 16) } : r;
  }
  async tokens() { return (await this.#req('/tokens')).tokens; }

  /** Launchpad (protocol 3+). Anyone with a nick opens their own launchpad (openLaunchpad, refundable deposit);
   *  `service` below is a launchpad id (padInfo(address).id). Launched tokens have 6 decimals; amounts are in units.
   *  launch(account, { service, symbol, name, about = '', image = '', buy = 0 }) — buy = XPC units for the first buy.
   *  buy(account, id, xpcUnits, minOut) · sell(account, id, tokenUnits, minOut) — on the curve.
   *  poolSwap(account, id, 'XPC' | 'token', amount, minOut) — after graduation.
   *  setLaunchFees(account, { service, feeBps, authorBps }) — the owner of the launchpad.
   *  Use launchQuote first and pass a minOut a little lower (slippage). */
  async launch(account, { service, symbol, name, about = '', image = '', buy = 0 }, { onProgress } = {}) {
    const r = await this.#kindAction(account, 'token', 'launch', { service, symbol, name, about, image, buy }, onProgress);
    return { ...r, tokenId: r.id.slice(0, 16) };
  }
  async buy(account, id, xpc, minOut = 0, { onProgress } = {}) { return this.#kindAction(account, 'token', 'buy', { id, xpc, minOut }, onProgress); }
  async sell(account, id, amount, minOut = 0, { onProgress } = {}) { return this.#kindAction(account, 'token', 'sell', { id, amount, minOut }, onProgress); }
  async poolSwap(account, id, give, amount, minOut = 0, { onProgress } = {}) { return this.#kindAction(account, 'token', 'swap', { id, give, amount, minOut }, onProgress); }
  async setLaunchFees(account, { service, feeBps, authorBps }, { onProgress } = {}) { return this.#kindAction(account, 'token', 'lpcfg', { service, feeBps, authorBps }, onProgress); }
  /** An account's launchpad and relay: { id, open, feeBps?, authorBps?, deposit?, relay, deposits: { token, pad, relay } } */
  async padInfo(who) { return this.#req(`/pad/${encodeURIComponent(who)}`); }
  /** Open (first time locks the deposit) or retune your launchpad. feeBps ≤ 2000 (20 %), authorBps — the token author's share of it. */
  async openLaunchpad(account, { feeBps = 100, authorBps = 3000 } = {}, { onProgress } = {}) {
    const { id } = await this.padInfo(account.address);
    return { ...(await this.#kindAction(account, 'token', 'lpcfg', { service: id, feeBps, authorBps }, onProgress)), padId: id };
  }
  /** Close your launchpad: the deposit comes back; its tokens keep trading without a launchpad fee. */
  async closeLaunchpad(account, { onProgress } = {}) {
    const { id } = await this.padInfo(account.address);
    return this.#kindAction(account, 'token', 'lpclose', { service: id }, onProgress);
  }
  /** Run a messenger relay at url (first time locks the deposit); url '' closes it and returns the deposit. */
  async setRelay(account, url, { onProgress } = {}) { return this.#kindAction(account, 'token', 'relay', { url }, onProgress); }

  // ── shared payments (protocol 3+) ──
  /** Collect XPC for `to`. parts: [{ who, amount }] (fixed payers, each pays exactly their part) or null (anyone chips in).
   *  goal — total units (= sum of parts for a list); until — ms timestamp (1 minute … 90 days ahead). If the goal is not
   *  reached in time, everyone gets their money back automatically. Returns { id }. */
  async openSplit(account, { to, goal, parts = null, until, memo = null }, { onProgress } = {}) {
    const dest = await this.resolve(to);
    const ps = parts ? await Promise.all(parts.map(async (p) => ({ who: await this.resolve(p.who), amount: p.amount }))) : null;
    return this.#kindAction(account, 'token', 'split', { to: dest, goal: ps ? ps.reduce((n, p) => n + p.amount, 0) : goal, parts: ps, until, memo }, onProgress);
  }
  /** Pay into a shared payment (your exact part for a list). */
  async chipIn(account, id, amount, { onProgress } = {}) { return this.#kindAction(account, 'token', 'chip', { id, amount }, onProgress); }
  /** The creator cancels: everyone is refunded. */
  async cancelSplit(account, id, { onProgress } = {}) { return this.#kindAction(account, 'token', 'unsplit', { id }, onProgress); }
  /** Shared payments: status open | done | cancelled | expired; who — creator, payer or recipient (address or @nick). */
  async splits({ status = null, who = null, limit = 100 } = {}) {
    const q = new URLSearchParams({ limit: String(limit) });
    if (status) q.set('status', status);
    if (who) q.set('who', who);
    return (await this.#req(`/splits?${q}`)).splits;
  }
  async split(id) { const r = await this.#req(`/split/${id}`); if (r.__notFound) fail('NOT_FOUND', 'No such shared payment'); return r; }

  async launches({ service = null, status = null, limit = 100 } = {}) {
    const q = new URLSearchParams({ limit: String(limit) });
    if (service) q.set('service', service);
    if (status) q.set('status', status);
    return (await this.#req(`/launches?${q}`)).launches;
  }
  async launchInfo(id) { const r = await this.#req(`/launch/${id}`); if (r.__notFound) fail('NOT_FOUND', 'Not on the launchpad'); return r; }
  async launchQuote(id, { op, amount, give = 'XPC' }) { return (await this.#req(`/launch-quote/${id}?op=${op}&amount=${amount}&give=${give}`)).quote; }

  /** Atomic swaps (network protocol version 2+). Assets are 'XPC' or a token id; amounts in units.
   *  offer(account, { give, giveAmount, want, wantAmount, to = null, days = 7 }) locks what you give;
   *  takeOffer(account, id) swaps both sides in one seal; cancelOffer(account, id) returns what is locked. */
  async offer(account, { give, giveAmount, want, wantAmount, to = null, days = 7 }, { onProgress } = {}) {
    return this.#kindAction(account, 'token', 'offer', { give, giveAmount, want, wantAmount, to, until: Date.now() + Math.round(days * 86_400_000) }, onProgress);
  }
  async takeOffer(account, id, { onProgress } = {}) { return this.#kindAction(account, 'token', 'take', { id }, onProgress); }
  async cancelOffer(account, id, { onProgress } = {}) { return this.#kindAction(account, 'token', 'cancel', { id }, onProgress); }
  async offers({ status = 'open', asset = null, who = null, limit = 100 } = {}) {
    const q = new URLSearchParams({ limit: String(limit) });
    if (status) q.set('status', status);
    if (asset) q.set('asset', asset);
    if (who) q.set('who', who);
    return (await this.#req(`/offers?${q}`)).offers;
  }
  async offerInfo(id) { const r = await this.#req(`/offer/${id}`); if (r.__notFound) fail('NOT_FOUND', 'No such offer'); return r; }
  async tokenInfo(id) { const r = await this.#req(`/token/${id}`); if (r.__notFound) fail('NOT_FOUND', 'No such token'); return r; }
  async tokensOf(who) { return (await this.#req(`/tokens-of/${encodeURIComponent(who)}`)).tokens; }
  /** Fair random: commit { c: hash(secret), note } now; reveal { id, secret } after the next seal is final.
   *  Use makeSecret() for a secret and its c. */
  async rand(account, op, a, { onProgress } = {}) { return this.#kindAction(account, 'rand', op, a, onProgress); }
  async randInfo(id) { const r = await this.#req(`/rand/${id}`); if (r.__notFound) fail('NOT_FOUND', 'No such record'); return r; }

  /** Signs a rank action WITHOUT sending it (for relays such as an admin console). */
  async signRankAction(account, op, a = {}, { onProgress } = {}) {
    const info = await this.info();
    const work = (await this.#req('/work')).bits;
    return C.buildRankOp(account._keypair(), { net: info.net, work, op, a }, { onProgress });
  }
  /** Signs a governance proposal { title, changes, version } or ballot { proposal, choice } WITHOUT sending it. */
  async signGov(account, kind, fields, { onProgress } = {}) {
    const info = await this.info();
    const work = (await this.#req('/work')).bits;
    return C.buildGovOp(account._keypair(), { net: info.net, work, kind, ...fields }, { onProgress });
  }

  // ── stake, governance, guardians, profile (src/stake.mjs, src/gov.mjs, src/guard.mjs, src/profile.mjs) ──
  async #post(o, extra = {}) {
    const r = await this.#req('/x', o);
    if (r.status === 'ok' || r.status === 'known') return { id: o.z, ...extra };
    if (r.need) fail('BUSY', 'Network is busy, try again', { detail: r.error });
    fail('REJECTED', r.error ?? 'The network rejected this action', { detail: r.error ?? r.status });
  }
  async #bits() { return (await this.#req('/work')).bits; }
  /** Validators now, the next set, rules, supply: GET /validators. */
  async validators() { return this.#req('/validators'); }
  /** A validator's public key from its name, address or the key itself. */
  async validatorKey(who) {
    const s = String(who ?? '').trim();
    if (/^[0-9a-f]{5248}$/.test(s)) return s;
    const v = await this.validators();
    const all = [...(v.set ?? []), ...(v.keys ?? [])].filter((k) => k && k.pub);
    const hit = all.find((k) => k.name === s.replace(/^@/, '') || C.addressOf(k.pub) === s);
    if (!hit) fail('NOT_FOUND', `No validator «${s}» — see validators`);
    return hit.pub;
  }
  /** Stake units on a validator (they stay yours, locked to yourself; count from the next epoch). */
  async stake(account, validator, units, { onProgress } = {}) {
    const lock = await this.validatorKey(validator);
    const kp = account._keypair(), info = await this.info();
    const fresh = await this.#req(`/account/${kp.address}`);
    const free = C.freeOf(fresh);
    const have = free.reduce((s, u) => s + C.count(u.ranges), 0);
    if (have < units) fail('INSUFFICIENT_FUNDS', `Need ${formatXPC(units)}, free balance is ${formatXPC(have)}`, { need: units, have });
    const ranges = C.pickUnits(free, units);
    if (!ranges) fail('TOO_FRAGMENTED', 'Balance is split into too many pieces; send a part to yourself first');
    return this.#submit(await C.buildX(kp, { net: info.net, work: await this.#bits(), head: fresh.head, unspent: free }, kp.address, ranges, { lock, onProgress }));
  }
  /** Unlock staked units (from one validator, or any). They mature for the unbonding time before they can be sent. */
  async unstake(account, units, { validator = null, onProgress } = {}) {
    const lock = validator ? await this.validatorKey(validator) : null;
    const kp = account._keypair(), info = await this.info();
    const fresh = await this.#req(`/account/${kp.address}`);
    const staked = (fresh.unspent ?? []).filter((u) => u.final && u.lock && (!lock || u.lock === lock));
    const have = staked.reduce((s, u) => s + C.count(u.ranges), 0);
    if (have < units) fail('INSUFFICIENT_FUNDS', `Staked ${formatXPC(have)}${lock ? ' on this validator' : ''}, asked ${formatXPC(units)}`, { need: units, have });
    const ranges = C.pickUnits(staked, units);
    if (!ranges) fail('TOO_FRAGMENTED', 'Stake is split into too many pieces; unstake in smaller parts');
    return this.#submit(await C.buildX(kp, { net: info.net, work: await this.#bits(), head: fresh.head, unspent: staked }, kp.address, ranges, { source: 'locked', onProgress }));
  }
  /** Proposals, votes and tallies: GET /gov. */
  async gov() { return this.#req('/gov'); }
  /** Propose network changes { parameter: value } and/or a new protocol version (needs stake ≥ proposalMinStake). */
  async propose(account, { title, changes = {}, version = null }, { onProgress } = {}) {
    return this.#post(await this.signGov(account, 'proposal', { title, changes, version }, { onProgress }));
  }
  /** Vote on a proposal (its z): yes | no | abstain. The last vote counts. */
  async vote(account, proposal, choice, { onProgress } = {}) {
    if (!['yes', 'no', 'abstain'].includes(choice)) fail('BAD_CHOICE', 'yes, no or abstain');
    return this.#post(await this.signGov(account, 'ballot', { proposal, choice }, { onProgress }));
  }
  /** Guardians and limits of an address or @nick: { guard, pending, sentToday, recovery, guarding }. */
  async guardInfo(who) {
    const r = await this.#req(`/guard/${encodeURIComponent(who)}`);
    if (r.__notFound) fail('NOT_FOUND', 'Unknown address or nick');
    return r;
  }
  /** Set protection: guardians (@nicks or addresses, up to 5), threshold for recovery, daily limit in units (null = none).
   *  co — a guardian's Account: with it a change to protection already on applies at once, else after the delay. */
  async setGuard(account, { guardians = [], threshold = null, limit = null, co = null }, { onProgress } = {}) {
    const kp = account._keypair(), info = await this.info();
    const addrs = [];
    for (const g of guardians) addrs.push(await this.resolve(g));
    if (addrs.includes(kp.address)) fail('BAD_GUARDIAN', 'You cannot guard yourself');
    const cur = await this.guardInfo(kp.address);
    const n = Math.max(cur.guard?.n ?? 0, cur.pending?.n ?? 0) + 1;
    const th = addrs.length ? (threshold ?? Math.min(2, addrs.length)) : 0;
    let g = await C.buildGuard(kp, { net: info.net, work: await this.#bits(), n, guardians: addrs, threshold: th, limit }, { onProgress });
    if (co) g = { ...g, co: await C.cosign(co._keypair(), 'guard', g.z) };
    return this.#post(g, { delayed: Boolean(cur.guard && !co && (cur.guard.guardians.length || cur.guard.limit !== null)) });
  }
  /** A guardian starts a recovery request: move everything of `who` to `to`. Returns the request (pass it to the other guardians). */
  async recoverRequest(account, who, to, { onProgress } = {}) {
    const info = await this.info();
    const r = await C.buildRecover({ net: info.net, work: await this.#bits(), account: await this.resolve(who), to: await this.resolve(to) }, { onProgress });
    return C.addRecoverSig(r, account._keypair());
  }
  /** Another guardian adds a signature to a recovery request. */
  async signRecover(account, request) { return C.addRecoverSig(request, account._keypair()); }
  /** Send a recovery request with enough guardian signatures. It runs after the recovery delay unless the owner cancels. */
  async submitRecover(request) { return this.#post(request); }
  /** The owner cancels a recovery request against this account. */
  async cancelRecover(account, { onProgress } = {}) {
    const kp = account._keypair(), info = await this.info();
    const g = await this.guardInfo(kp.address);
    if (!g.recovery) fail('NOT_FOUND', 'There is no recovery request for this account');
    return this.#post(await C.buildRCancel(kp, { net: info.net, work: await this.#bits(), target: g.recovery.z }, { onProgress }));
  }
  /** A guardian's second signature over a transfer (X) above the owner's daily limit: returns the X with co filled in.
   *  The X comes from somebody else: show who pays whom and how much, and only then sign. Its z must be the hash of that. */
  async cosignX(account, x) {
    const { co, z, u, i, ...body } = x ?? {};
    if (C.hash(C.canon(body)) !== z || body.net !== (await this.info()).net) fail('BAD_X', 'This transfer does not match its z, or it is from another network');
    return { ...x, co: await C.cosign(account._keypair(), 'x', x.z) };
  }
  /** Profile of an address or @nick: { address, nick, profile, pending }. */
  async profile(who) {
    const r = await this.#req(`/profile/${encodeURIComponent(who)}`);
    if (r.__notFound) fail('NOT_FOUND', 'Unknown address or nick');
    return r;
  }
  /** Set name (≤ 64), bio (≤ 280) and, for a validator key, commission 0–20 %. Fields left undefined keep their value. */
  async setProfile(account, { name, bio, commission } = {}, { onProgress } = {}) {
    const kp = account._keypair(), info = await this.info();
    const cur = await this.profile(kp.address);
    const last = [cur.profile, ...(cur.pending ?? [])].filter(Boolean).sort((a, b) => b.n - a.n)[0] ?? null;
    const p = await C.buildProfile(kp, {
      net: info.net, work: await this.#bits(), n: (last?.n ?? 0) + 1,
      name: name ?? last?.name ?? '', bio: bio ?? last?.bio ?? '', commission: commission === undefined ? (last?.commission ?? null) : commission,
      msg: last && 'msg' in last ? last.msg : undefined,
    }, { onProgress });
    return this.#post(p);
  }

  // ── hash locks (atomic swaps) and multisig vaults — protocol 4 (src/escrow.mjs) ──
  /** Lock XPC for `to` under a SHA-256 hash (64 hex) until a time (ms, ≤ 30 days). `to` (or anyone) takes it with the secret
   *  before then; after it the XPC return to you automatically. Returns { id }. */
  async lock(account, { to, amount, hash, until, memo = '' }, { onProgress } = {}) {
    return this.#kindAction(account, 'escrow', 'lock', { to: await this.resolve(to), amount, hash, until, memo }, onProgress);
  }
  /** Take a lock with its secret (hex). The secret becomes public — that is what makes a cross-chain swap atomic. */
  async unlock(account, id, secret, { onProgress } = {}) { return this.#kindAction(account, 'escrow', 'unlock', { id, secret }, onProgress); }
  /** A lock or a vault or a vault payment by id (same as escrowInfo). */
  async lockInfo(id) { return this.escrowInfo(id); }
  /** Create a vault: members (@nicks or addresses, you included, 2–10), threshold = approvals needed to pay. Returns { id }. */
  async createVault(account, { name, members, threshold }, { onProgress } = {}) {
    const list = [...new Set(await Promise.all(members.map((m) => this.resolve(m))))];
    if (!list.includes(account.address)) list.push(account.address);
    list.sort();
    return this.#kindAction(account, 'escrow', 'vault', { members: list, threshold, name }, onProgress);
  }
  async deposit(account, vault, amount, { onProgress } = {}) { return this.#kindAction(account, 'escrow', 'deposit', { id: vault, amount }, onProgress); }
  /** Propose a payment from a vault (counts as your approval). Returns { id } of the payment. */
  async proposeSpend(account, vault, { to, amount, memo = '' }, { onProgress } = {}) {
    return this.#kindAction(account, 'escrow', 'spend', { id: vault, to: await this.resolve(to), amount, memo }, onProgress);
  }
  async approveSpend(account, spend, { onProgress } = {}) { return this.#kindAction(account, 'escrow', 'approve', { id: spend }, onProgress); }
  async revokeSpend(account, spend, { onProgress } = {}) { return this.#kindAction(account, 'escrow', 'revoke', { id: spend }, onProgress); }

  // ── subscriptions and scheduled payments — protocol 4 ──
  /** Allow `to` to take `amount` units once per `period` ms, `count` times (null = until cancelled). Returns { id }. */
  async subscribe(account, { to, amount, period, count = null, memo = '' }, { onProgress } = {}) {
    return this.#kindAction(account, 'escrow', 'sub', { to: await this.resolve(to), amount, period, count, memo }, onProgress);
  }
  /** The recipient takes this period's payment. */
  async collect(account, id, { onProgress } = {}) { return this.#kindAction(account, 'escrow', 'collect', { id }, onProgress); }
  /** Payer or recipient ends a subscription. */
  async unsubscribe(account, id, { onProgress } = {}) { return this.#kindAction(account, 'escrow', 'unsub', { id }, onProgress); }
  /** Pay `amount` to `to` at time `at` (ms); the XPC leave now and arrive then. Returns { id }. */
  async payLater(account, { to, amount, at, memo = '' }, { onProgress } = {}) {
    return this.#kindAction(account, 'escrow', 'later', { to: await this.resolve(to), amount, at, memo }, onProgress);
  }
  /** Call a scheduled payment back before its time. */
  async recall(account, id, { onProgress } = {}) { return this.#kindAction(account, 'escrow', 'recall', { id }, onProgress); }

  // ── explorer ──
  /** Network stats: GET /stats. */
  async stats() { return this.#req('/stats'); }
  /** Latest actions on the network: GET /recent. */
  async recent() { return this.#req('/recent'); }
  /** One seal (block) header by height. */
  async seal(h) { const r = await this.#req(`/seal/${Number(h)}`); if (r.__notFound) fail('NOT_FOUND', 'No such seal'); return r; }
  /** Any signed object by id with its state: { object, state }. */
  async tx(id) {
    const [o, s] = await Promise.all([this.#req(`/xraw/${encodeURIComponent(id)}`), this.#req(`/x/${encodeURIComponent(id)}`)]);
    if (o.__notFound && s.__notFound) fail('NOT_FOUND', 'No such id');
    return { object: o.__notFound ? null : o, state: s.state ?? null, info: s };
  }
  /** The finality certificate of the latest seal (votes of validators). */
  async checkpoint() { return this.#req('/checkpoint'); }

  // ── messenger (sdk/msg.mjs, sdk/relay.mjs): end-to-end, post-quantum, sealed sender ──
  /** The messenger (sdk/msg.mjs MsgClient) over this node connection. */
  get msg() { return (this._msg ??= new M.MsgClient({ req: (p, b) => this.#req(p, b) })); }
  /** Public messenger keys of an @nick or address: { address, nick, x, k, relay, relayUrl } or null. */
  async msgKeys(who) { return this.msg.keysOf(who); }
  /** Messenger relays open now (anyone's, with a deposit): [{ service, owner, name, url }]; service is the relay id. */
  async relays() { return this.msg.relays(); }
  /** Publish (or rotate) this account's messenger keys in its profile, with the chosen relay (a relay id from relays()). Needs a nick. */
  async publishMsgKeys(account, relay, opts) { return this.#wrap(() => this.msg.publish(account._keypair(), relay, opts)); }
  /** Send a message to an @nick or address: sealed for their keys, delivered to their relay. */
  async sendMessage(account, to, text, opts) { return this.#wrap(() => this.msg.send(account._keypair(), to, text, opts)); }
  /** Read this account's mailbox: opened, signature-checked messages. */
  async inbox(account, opts) { return this.#wrap(() => this.msg.inbox(account._keypair(), opts)); }
  /** Delete read boxes from the relay. */
  async ackMessages(account, ids) { return this.msg.ack(account._keypair(), ids); }
  async #wrap(f) { try { return await f(); } catch (e) { if (e instanceof XChainError) throw e; fail(e.code ?? 'MESSENGER', e.message); } }

  /** A transfer's state now: pending | final | cancelled | rejected | invalid (null when the node does not know it). */
  async state(id) { return (await this.#req(`/x/${id}`)).state ?? null; }

  /** Wait until an action is sealed (final). Throws REJECTED / TIMEOUT. */
  async waitFinal(id, { timeoutMs = 60_000, every = 800 } = {}) {
    const t0 = Date.now();
    while (Date.now() - t0 < timeoutMs) {
      const s = (await this.#req(`/x/${id}`)).state;
      if (s === 'final') return 'final';
      if (s === 'rejected' || s === 'conflict' || s === 'cancelled') fail('REJECTED', 'The network rejected this action', { detail: s });
      await new Promise((r) => setTimeout(r, every));
    }
    fail('TIMEOUT', 'Not sealed in time — check again later');
  }
}

// ───────────── invoices (payment requests) ─────────────
// A shop or service asks for a payment with a link (or the same text in a QR code):
//   xchain:pay?to=x…&units=2500&memo=order%201842&exp=1795999999999&label=Disk%20Cloud[&pub=…&sig=…]
// pub + sig (optional): the shop signs the request with its key, so the payer's wallet can show that the
// request really comes from that address (and nobody changed the amount or the address on the way).
const INVOICE_PREFIX = 'xchain/invoice/v1|';
const invoiceBody = (i) => ({ to: i.to, units: i.units, memo: i.memo, expires: i.expires ?? null, label: i.label ?? '' });

/** Make a payment request. Pass account (the shop's) to sign it. Returns { uri, invoice }. */
export async function makeInvoice({ to, units, memo, expires = null, label = '' }, account = null) {
  if (!C.isAddress(to)) fail('BAD_ADDRESS', 'Invoice: to must be an x… address');
  if (!Number.isSafeInteger(units) || units < 1) fail('BAD_AMOUNT', 'Invoice: units must be a positive integer (1 XPC = 1000)');
  if (C.memoProblem?.(memo)) fail('BAD_MEMO', C.memoProblem(memo));
  const invoice = { to, units, memo, expires, label: String(label).slice(0, 64) };
  const q = new URLSearchParams({ to, units: String(units), memo });
  if (expires) q.set('exp', String(expires));
  if (invoice.label) q.set('label', invoice.label);
  if (account) {
    const kp = account._keypair();
    if (kp.address !== to) fail('BAD_SIGNER', 'Invoice: sign with the key of the address that gets paid');
    const sig = await kp.sign(C.hash(INVOICE_PREFIX + C.canon(invoiceBody(invoice))));
    q.set('pub', kp.pub); q.set('sig', sig);
    invoice.signed = true;
  }
  return { uri: `xchain:pay?${q}`, invoice };
}

/** Read a payment request (link or QR text). signed: true only if the signature checks out for the `to` address. */
export async function parseInvoice(uri) {
  const s = String(uri || '').trim();
  if (!s.startsWith('xchain:pay?')) fail('BAD_INVOICE', 'Not an xchain payment request');
  const q = new URLSearchParams(s.slice('xchain:pay?'.length));
  const inv = { to: q.get('to'), units: Number(q.get('units')), memo: q.get('memo') ?? '', expires: q.get('exp') ? Number(q.get('exp')) : null, label: q.get('label') ?? '' };
  if (!C.isAddress(inv.to) || !Number.isSafeInteger(inv.units) || inv.units < 1 || C.memoProblem?.(inv.memo)) fail('BAD_INVOICE', 'The payment request is damaged');
  inv.signed = false;
  const pub = q.get('pub'), sig = q.get('sig');
  if (pub && sig) inv.signed = C.addressOf(pub) === inv.to && await C.verifySig(pub, C.hash(INVOICE_PREFIX + C.canon(invoiceBody(inv))), sig);
  inv.expired = Boolean(inv.expires && Date.now() > inv.expires);
  return inv;
}

/** A fresh secret for a hash lock and its SHA-256 hash (both hex): the same hash works in Bitcoin and Ethereum HTLCs. */
export async function makeSwapSecret(bytes = 32) {
  const secret = C.randomBytes(bytes);
  return { secret: C.toHex(secret), hash: await sha256Hex(secret) };
}
export async function sha256Hex(bytes) { return C.toHex(new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', typeof bytes === 'string' ? C.fromHex(bytes) : bytes))); }

/** A fresh secret for fair random and its commitment c = hash(secret). Keep the secret until you reveal it. */
export function makeSecret() {
  const secret = C.toHex(C.randomBytes(32));
  return { secret, c: C.hash(secret) };
}
/** Check a fair-random result yourself: the secret, its commitment and the key of the seal right after the commit. */
export const randResult = (secret, sealKey) => C.hash(`xchain/rand/v1|${secret}|${sealKey}`);
