// xchain · launchpad (pump.fun-like) and pools — protocol version 3 and up, on services with «token.launchpad»
//
// launch  a: { service, symbol, name, about, image, buy }   anyone with a nick, on a type-II service
//            The chain creates the whole supply (SUPPLY): CURVE_TOKENS go on the bonding curve, POOL_TOKENS wait for the
//            pool. Nobody gets tokens for free; the author may only buy first, in the same action (buy = XPC units, 0 = none).
//            Fee: tokenFee XPC to the network wallet (as for any token).
// buy     a: { id, xpc, minOut }     spend up to `xpc` units of XPC (fee included); get ≥ minOut token units, else nothing
// sell    a: { id, amount, minOut }  sell `amount` token units back to the curve; get ≥ minOut XPC units, else nothing
// swap    a: { id, give, amount, minOut }  in the pool after graduation; give = 'XPC' | 'token'
// lpcfg   a: { service, feeBps, authorBps }  the head of the service: its fee on every trade (≤ MAX_FEE_BPS) and the part
//            of that fee that goes to the token's author (0–10000 of the fee)
//
// The curve is a constant product with virtual reserves (VX0 XPC, VT0 tokens). When the last curve token is sold the
// same seal opens the pool: the XPC the curve holds + POOL_TOKENS, x·y = k, POOL_FEE_BPS stays in the pool. Nobody owns
// the pool — its liquidity is locked forever. All math is integer (BigInt); rounding always favours the curve / pool.
// XPC is held the way escrow holds it: the seal burns the buyer's units and later issues them (ctx.payouts).

const U = 1_000_000n;                               // token decimals: 6
export const DECIMALS = 6;
export const SUPPLY = 1_000_000_000n * U;           // 1e15 units — below 2^53
export const CURVE_TOKENS = 800_000_000n * U;
export const POOL_TOKENS = SUPPLY - CURVE_TOKENS;
export const VX0 = 1_706_000n;                      // 1,706 XPC (units: 1 XPC = 1000)
export const VT0 = 1_073_000_000n * U;
export const POOL_FEE_BPS = 30n;                    // 0.3 % stays in the pool
export const MAX_FEE_BPS = 2000;                    // a service takes at most 20 % (owner decision 2026-11-30)
export const DEFAULT_CFG = { feeBps: 100, authorBps: 3000 }; // 1 % to the service, 30 % of it to the author
export const MAX_CURVES = 100_000;

const BPS = 10_000n;
const ceilDiv = (a, b) => (a + b - 1n) / b;
const num = (b) => { const n = Number(b); if (!Number.isSafeInteger(n)) throw new Error('amount too large'); return n; };

export const newCurve = ({ id, service, author, t }) => ({ id, service, author, vx: Number(VX0), vt: Number(VT0), x: 0, left: Number(CURVE_TOKENS), status: 'curve', opened: t, graduated: null });

// The service's fee and the author's part: { fee, author } in units (fee includes the author's part).
function split(amount, cfg) {
  const fee = ceilDiv(amount * BigInt(cfg.feeBps), BPS);
  const author = (fee * BigInt(cfg.authorBps)) / BPS;
  return { fee, author };
}

// Buy on the curve with at most `spend` XPC units. Returns { cost (net to the curve), fee, author, out, graduate }.
export function quoteBuy(c, spend, cfg) {
  const vx = BigInt(c.vx), vt = BigInt(c.vt), left = BigInt(c.left), k = vx * vt;
  let net = (BigInt(spend) * BPS) / (BPS + BigInt(cfg.feeBps)); // what is left for the curve after the fee
  let out = vt - ceilDiv(k, vx + net);
  if (out >= left) { out = left; net = ceilDiv(k, vt - left) - vx; } // the last tokens: pay only what they cost
  if (out <= 0n || net <= 0n) return null;
  let { fee, author } = split(net, cfg);
  if (net + fee > BigInt(spend)) { // rounding of the fee: one unit less to the curve, recount
    if (out === left) return null; // the last tokens cost more than offered
    net -= 1n; out = vt - ceilDiv(k, vx + net); ({ fee, author } = split(net, cfg));
    if (out <= 0n || net + fee > BigInt(spend)) return null;
  }
  return { cost: num(net), fee: num(fee), author: num(author), out: num(out), graduate: out === left };
}

// Sell `amount` token units to the curve. Returns { gross, fee, author, out }.
export function quoteSell(c, amount, cfg) {
  const vx = BigInt(c.vx), vt = BigInt(c.vt), k = vx * vt;
  let gross = vx - ceilDiv(k, vt + BigInt(amount));
  if (gross > BigInt(c.x)) gross = BigInt(c.x);
  if (gross <= 0n) return null;
  const { fee, author } = split(gross, cfg);
  return { gross: num(gross), fee: num(fee), author: num(author), out: num(gross - fee) };
}

// Pool swap: give `amount` of one side. The service fee is always taken in XPC (off the input when XPC goes in,
// off the output when XPC comes out); the pool fee stays inside the pool.
// Returns { fee, author, inPool (what enters the pool), outPool (what leaves the pool), out (to the trader) }.
export function quoteSwap(p, give, amount, cfg) {
  const a = BigInt(amount);
  const swapIn = (inPool, rin, rout) => (rout * ((inPool * (BPS - POOL_FEE_BPS)) / BPS)) / (rin + (inPool * (BPS - POOL_FEE_BPS)) / BPS);
  if (give === 'XPC') {
    const { fee, author } = split(a, cfg);
    const inPool = a - fee;
    const outPool = swapIn(inPool, BigInt(p.x), BigInt(p.t));
    if (inPool <= 0n || outPool <= 0n || outPool >= BigInt(p.t)) return null;
    return { fee: num(fee), author: num(author), inPool: num(inPool), outPool: num(outPool), out: num(outPool) };
  }
  const outPool = swapIn(a, BigInt(p.t), BigInt(p.x));
  if (outPool <= 0n || outPool >= BigInt(p.x)) return null;
  const { fee, author } = split(outPool, cfg);
  if (fee >= outPool) return null;
  return { fee: num(fee), author: num(author), inPool: num(a), outPool: num(outPool), out: num(outPool - fee) };
}

// Spot price, XPC units per whole token (10^6 units), as a float for display.
export const priceOf = (c) => (c.status === 'curve' ? (c.vx / c.vt) * Number(U) : (c.pool.x / c.pool.t) * Number(U));
