// xchain · network parameters and units
//
// The token is XPC. 1 XPC = 1000 units. Inside the network every unit has its own number (#1, #2…),
// so all «tokens» in X, stake and seals are units, and people are shown XPC.
//
// Two parameter sets:
//   MAIN — production: epoch 6 h, unbonding 14 days, exclusion 90 days…
//   DEV  — the same rules, but time is compressed so tests pass in minutes.

export const UNIT = 1000;                 // units in 1 XPC
export const TICKER = 'XPC';
// The protocol version this code understands. The network moves to a new version by a vote (src/gov.mjs);
// after that a node with old code stops and asks to be updated.
export const PROTOCOL_VERSION = Number(process.env.XCHAIN_PROTOCOL ?? 5); // 5: fair missed turns (MISS_VERSION below) · 4: hash locks (atomic swaps) and multisig vaults · 2: atomic swaps (token offer / take / cancel) · 3: open protocol — no ranks, refundable deposits, launchpads and relays of anyone, shared payments
// Missed turns from protocol 5 (audit L-5). Before: every round that did not end in a seal was a miss for its author,
// also when the whole network stood still (a validator with over 1/3 of stake offline), so honest validators could be
// benched for someone else's outage. From protocol 5:
//   • a seal that needed STALL_ROUNDS failed rounds or more counts for nobody: the network was waiting, not one validator;
//   • otherwise one seal gives a validator at most one turn and at most one miss, however many of its rounds it had.
export const MISS_VERSION = 5;
export const STALL_ROUNDS = 3;

export const MAX_SUPPLY = 100_000_000 * UNIT;   // the cap
export const GENESIS_SUPPLY = 80_000_000 * UNIT; // at the start; the other 20 million — rewards
export const REWARD_POOL = MAX_SUPPLY - GENESIS_SUPPLY;

const SEC = 1000, MIN = 60 * SEC, HOUR = 60 * MIN, DAY = 24 * HOUR;
export const YEAR_MS = 365 * DAY;

export const MAIN = {
  epochMs: 6 * HOUR,             // the validator set is recalculated every 6 h
  unbondMs: 14 * DAY,            // unlocked tokens «mature» for 14 days
  jailMs: 90 * DAY,              // exclusion for a double vote
  slashPct: 20,                  // % of stake burned for a double vote
  minStake: 1000 * UNIT,         // to become a validator
  minDelegation: 1 * UNIT,       // the smallest stake in one X
  maxCommission: 20,             // % — the validator chooses from 0 to 20
  defaultCommission: 10,         // if the validator chose nothing
  capPct: 20,                    // weight cap of one validator…
  capFrom: 7,                    // …when the set has at least 7 validators
  missPct: 10,                   // > 10 % of one's turns missed in an epoch → paused for the next epoch
  firstYearReward: 4_000_000 * UNIT, // rewards for the first year (5 % of 80 million)
  rewardDecayPct: 20,            // each next year 20 % less (in total ≤ 20 million)
  maxRewardGapMs: MIN,           // no reward accumulates for a pause without seals longer than a minute
  heartbeatMs: MIN,              // an empty seal if there were no transfers for a minute
  nickFee: 1 * UNIT,             // 1 XPC per nick
  tokenFee: 10 * UNIT,           // 10 XPC to issue a token (to the network wallet)
  tokenDeposit: 100 * UNIT,      // open protocol: refundable deposit for a token (back on retire)
  padDeposit: 1000 * UNIT,       // … for a launchpad (back on close)
  relayDeposit: 100 * UNIT,      // … for a messenger relay (back on close)
  nickSalePermille: 5,           // 0.5 % of a nick sale
  offerMaxMs: 14 * DAY,          // a nick sale offer is valid for up to 14 days
  ratePerSec: 10,                // transfers per second from one address
  workBase: 13,                  // work bits at normal times (≈ 8 thousand tries; a phone — fractions of a second)
  workMaxExtra: 3,               // under load — up to +3 bits (8 times more), i.e. up to 16 bits ≈ 2 s on a phone
  workSteps: [5, 20, 50],        // X/s the node sees over the last 10 s: over 5 → +1 bit, 20 → +2, 50 → +3
  workBacklog: 500,              // or this many unsealed X in the queue → at least +2
  guardDelayMs: 7 * DAY,         // a protection change without a guardian's signature takes effect after 7 days
  recoverDelayMs: 7 * DAY,       // recovery by guardians runs after 7 days (the owner can cancel)
  limitWindowMs: DAY,            // the daily limit of transfers without a second signature
  voteMs: 7 * DAY,               // a vote on a proposal lasts 7 days
  activationDelayMs: 2 * DAY,    // an accepted change turns on after 2 days (time to update nodes)
  quorumPct: 40,                 // ≥ 40 % of all stake must vote
  passFrac: [2, 3],              // «yes» > 2/3 of «yes» + «no»
  proposalMinStake: 1000 * UNIT, // whoever has this much staked may propose
  maxOpenProposals: 20,
  minBalanceForSettings: 1 * UNIT, // profile and protection — only for accounts with at least 1 XPC (protection from flooding)
  dev: false,
};

export const DEV = {
  ...MAIN,
  epochMs: 20 * SEC,
  unbondMs: 15 * SEC,
  jailMs: 60 * SEC,
  minStake: 50 * UNIT,
  heartbeatMs: 10 * SEC,
  guardDelayMs: 20 * SEC,
  recoverDelayMs: 30 * SEC,
  voteMs: 40 * SEC,
  activationDelayMs: 15 * SEC,
  dev: true,
};

// Public test network: production economics, but hours instead of days and a slower heartbeat,
// so the seal journal grows slowly (once per 5 min ≈ 17 MB a day per node). The node's test commands are closed.
export const TEST = {
  ...MAIN,
  epochMs: HOUR,
  unbondMs: HOUR,
  jailMs: 6 * HOUR,
  heartbeatMs: 5 * MIN,
  maxRewardGapMs: 5 * MIN,       // the reward accumulates between rare heartbeats too
  guardDelayMs: HOUR,
  recoverDelayMs: HOUR,
  voteMs: 6 * HOUR,
  activationDelayMs: 30 * MIN,
  testnet: true,
  dev: false,
};

// All parameters from the network config (whatever is not set — from MAIN).
export function rulesOf(config) {
  const r = { ...MAIN, ...(config.rules ?? {}) };
  r.genesisTime = config.genesis.time;
  r.feeAddress = config.feeAddress ?? null;
  return r;
}

// How much reward a seal with time `t` gets, if the previous seal had time `prevT`.
// The rate goes by the year since genesis; each year rewardDecayPct % less.
export function rewardFor(r, prevT, t, mintedSoFar) {
  const dt = Math.max(0, Math.min(t - prevT, r.maxRewardGapMs));
  const year = Math.max(0, Math.floor((t - r.genesisTime) / YEAR_MS));
  const perYear = r.firstYearReward * Math.pow(1 - r.rewardDecayPct / 100, year);
  const amount = Math.floor((perYear * dt) / YEAR_MS);
  return Math.max(0, Math.min(amount, REWARD_POOL - mintedSoFar));
}

// ───────────── showing and entering amounts ─────────────

// 12345 units → "12.345 XPC"
export function xpc(units, { ticker = true } = {}) {
  const neg = units < 0;
  const u = Math.abs(units);
  const whole = Math.floor(u / UNIT).toLocaleString('en-US').replace(/ /g, ' ');
  const frac = String(u % UNIT).padStart(3, '0').replace(/0+$/, '');
  return `${neg ? '-' : ''}${whole}${frac ? '.' + frac : ''}${ticker ? ' ' + TICKER : ''}`;
}

// "1.5" | "1,5" → 1500 units
export function parseXpc(s) {
  const t = String(s).trim().replace(',', '.');
  if (!/^\d+(\.\d{1,3})?$/.test(t)) throw new Error(`amount «${s}»: a number of XPC, at most 3 decimals`);
  const [w, f = ''] = t.split('.');
  return Number(w) * UNIT + Number(f.padEnd(3, '0'));
}

export const fmtDuration = (ms) => {
  if (ms % DAY === 0) return `${ms / DAY} d`;
  if (ms % HOUR === 0) return `${ms / HOUR} h`;
  if (ms % MIN === 0) return `${ms / MIN} min`;
  return `${Math.round(ms / SEC)} s`;
};
