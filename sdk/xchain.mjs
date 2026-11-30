// xchain SDK — the "skeleton" a website builds on. Browser + Node ≥ 24. Zero dependencies.
//
//   import { Account, XChain, formatXPC, parseXPC } from './xchain.mjs';
//
// Accounts live ONLY on the user's device: the secret never goes to the site or to a node.
// The site sees an address (x…), an optional @nick and signed objects — nothing else.
// Every error is an XChainError with a stable `code` (translate it on the site), see README.md.

import * as C from './xcrypto.mjs';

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

  /** From any TWO of the three backup parts (each part is 24 words). */
  static async fromParts(texts) {
    let e;
    try { e = C.combineParts(texts); } catch (err) { fail('INVALID_PARTS', 'Need two different valid parts', { detail: err.message }); }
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
    try { ranges = C.pickUnits(free, units); } catch { fail('TOO_FRAGMENTED', 'Balance is split into too many pieces; send a part to yourself first'); }
    const work = (await this.#req('/work')).bits + (opts.extraWork ?? 0);
    return C.buildX(kp, { net: info.net, work, head: fresh.head, unspent: free }, to, ranges, { hold: opts.hold ?? 0, nick: opts.nick ?? null, memo: opts.memo ?? null, onProgress: opts.onProgress });
  }

  async #submit(x) {
    const r = await this.#req('/x', x);
    if (r.status === 'ok' || r.status === 'known') return { id: x.z };
    if (r.need) fail('BUSY', 'Network is busy, try again', { detail: r.error });
    fail('REJECTED', 'The network rejected this action', { detail: r.error ?? r.status });
  }

  /** Send XPC. amount: '2.5' (XPC string) or { units }. to: @nick or x…. memo: what the payment is for (≤ 140 chars).
   *  onProgress(attempts) during proof-of-work. */
  async send(account, to, amount, { onProgress, hold = 0, memo = null } = {}) {
    const units = typeof amount === 'object' ? amount.units : parseXPC(amount);
    const addr = await this.resolve(to);
    if (addr === account.address) fail('SELF_SEND', 'This is your own address');
    return this.#submit(await this.#build(account, addr, units, { onProgress, hold, memo }));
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
  /** Service token: op = create { symbol, name, decimals, supply, max, mintable } | mint { id, to, amount }
   *  | send { id, to, amount, memo } | burn { id, amount } | freeze { id }. Token id = create id .slice(0, 16). */
  async token(account, op, a, { onProgress } = {}) {
    const r = await this.#kindAction(account, 'token', op, a, onProgress);
    return op === 'create' ? { ...r, tokenId: r.id.slice(0, 16) } : r;
  }
  async tokens() { return (await this.#req('/tokens')).tokens; }

  /** Atomic swaps (network protocol version 2+). Assets are 'XPC' or a token id; amounts in units.
   *  offer(account, { give, giveAmount, want, wantAmount, to = null, days = 7 }) locks what you give;
   *  takeOffer(account, id) swaps both sides in one seal; cancelOffer(account, id) returns what is locked. */
  async offer(account, { give, giveAmount, want, wantAmount, to = null, days = 7 }, { onProgress } = {}) {
    return this.#kindAction(account, 'token', 'offer', { give, giveAmount, want, wantAmount, to, until: Date.now() + Math.round(days * 86_400_000) }, onProgress);
  }
  async takeOffer(account, id, { onProgress } = {}) { return this.#kindAction(account, 'token', 'take', { id }, onProgress); }
  async cancelOffer(account, id, { onProgress } = {}) { return this.#kindAction(account, 'token', 'cancel', { id }, onProgress); }
  async offers({ status = 'open', asset = null, who = null, limit = 100 } = {}) {
    const q = new URLSearchParams({ status, limit: String(limit) });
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

/** A fresh secret for fair random and its commitment c = hash(secret). Keep the secret until you reveal it. */
export function makeSecret() {
  const secret = C.toHex(C.randomBytes(32));
  return { secret, c: C.hash(secret) };
}
/** Check a fair-random result yourself: the secret, its commitment and the key of the seal right after the commit. */
export const randResult = (secret, sealKey) => C.hash(`xchain/rand/v1|${secret}|${sealKey}`);
