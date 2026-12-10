// xchain · node state checkpoint
//
// Before, the node re-applied ALL seals from genesis on every start (with signature checks).
// On the main network 4500 seals took 37 s, and the time would grow with every minute of the network's life.
//
// Now every SNAP_EVERY seals the node writes nodeK.snap.json: the whole final state after seal h
// (lattice, nicks, stake, ranks, votes, validator sets by epoch…) and the key of seal h.
// On start: seals up to h are only read (for history and proofs), the state comes from the checkpoint,
// and only seals after h are applied. The checkpoint does not trust itself: its seal-h key must match
// seal h in the journal, otherwise the node takes the full path from genesis.
//
// The objects themselves (X, profiles…) are not written into the checkpoint — only their ids; they live in the pool journal.
// Rewards (mint) are short and unsigned — they are in the checkpoint in full.
//
// stateDigest — a fingerprint of the whole final state. Two nodes with the same history have the same fingerprint;
// the test (`node cli.mjs snap-test`) compares a full replay of history with a start from the checkpoint.

import { writeFileSync, renameSync, readFileSync, existsSync } from 'node:fs';
import { Lattice } from './lattice.mjs';
import { hash } from './crypto.mjs';

export const SNAP_VERSION = 3; // 2: + escrow deals · 3: + tokens, fair randomness, deal stages
export const SNAP_EVERY = Number(process.env.XCHAIN_SNAP_EVERY) || 500; // seals between checkpoints (the env knob is for tests)

// Map / Set / non-finite numbers → JSON and back (insertion order is kept).
export function encode(v) {
  if (v instanceof Map) return { $m: [...v].map(([k, x]) => [encode(k), encode(x)]) };
  if (v instanceof Set) return { $s: [...v].map(encode) };
  if (typeof v === 'number' && !Number.isFinite(v)) return { $n: String(v) };
  if (Array.isArray(v)) return v.map(encode);
  if (v && typeof v === 'object') { const o = {}; for (const [k, x] of Object.entries(v)) o[k] = encode(x); return o; }
  return v;
}

export function decode(v) {
  if (Array.isArray(v)) return v.map(decode);
  if (v && typeof v === 'object') {
    if (v.$m) return new Map(v.$m.map(([k, x]) => [decode(k), decode(x)]));
    if (v.$s) return new Set(v.$s.map(decode));
    if (v.$n) return Number(v.$n);
    const o = {}; for (const [k, x] of Object.entries(v)) o[k] = decode(x); return o;
  }
  return v;
}

// Node fields that together make up the final state (except the lattice — it is separate).
export const STATE_FIELDS = [
  'finalCancelled', 'finalJailed', 'finalProfiles', 'finalNicks', 'finalNickOf', 'finalGuards', 'finalRecovers', 'finalOut',
  'finalGuardIds', 'finalProposals', 'finalGovIds', 'finalRanks', 'finalRankIds', 'finalMinted', 'finalFees', 'finalNickFees',
  'finalProfileIds', 'finalUndos', 'finalEvidence', 'finalEscrows', 'finalEscrowIds', 'finalReissued', 'finalTokens', 'finalTokenIds', 'finalRands', 'finalRandIds', 'rules', 'netVersion', 'outdated', 'epochEnds', 'epochStart', 'vsets', 'vcomm',
];

// Profiles are stored as ids (the profile itself is in the pool).
const PROFILE_REF = (p) => p.z;

function latticeOf(L) {
  return {
    work: L.work,
    order: L.order,
    mints: L.order.map((id) => L.xs.get(id)).filter((x) => x?.mint),
    spent: [...L.spent],
    bySeq: [...L.bySeq],
    heads: [...L.heads],
    conflicts: L.conflicts.map((c) => ({ x: c.x.z, existing: c.existing, msg: c.msg })),
    maxToken: L.maxToken,
    burned: L.burned,
  };
}

function latticeFrom(d, genesis, objectOf) {
  const L = new Lattice(genesis, { work: d.work });
  const mints = new Map(d.mints.map((m) => [m.z, m]));
  L.xs = new Map();
  for (const id of d.order) {
    const x = id === genesis.z ? genesis : mints.get(id) ?? objectOf(id);
    if (!x) throw new Error(`no X ${id.slice(0, 12)}… in the pool`);
    L.xs.set(id, x);
  }
  L.order = [...d.order];
  L.spent = new Map(d.spent);
  L.bySeq = new Map(d.bySeq);
  L.heads = new Map(d.heads);
  L.conflicts = d.conflicts.map((c) => ({ x: objectOf(c.x) ?? { z: c.x }, existing: c.existing, msg: c.msg })).filter((c) => c.x);
  L.maxToken = d.maxToken;
  L.burned = d.burned;
  return L;
}

// The whole final state of the node as a JSON-ready object.
export function stateOf(node) {
  const st = {};
  for (const f of STATE_FIELDS) st[f] = node[f];
  st.finalProfiles = new Map([...node.finalProfiles].map(([a, p]) => [a, PROFILE_REF(p)]));
  return { lattice: latticeOf(node.final), ...encode(st) };
}

export function stateDigest(node) {
  return hash(JSON.stringify(stateOf(node)));
}

export function writeSnapshot(node, path) {
  const h = node.seals.length;
  const body = { v: SNAP_VERSION, net: node.net, h, seal: node.lastSealId(), time: Date.now(), state: stateOf(node) };
  const text = JSON.stringify(body);
  const tmp = path + '.tmp';
  writeFileSync(tmp, text);
  renameSync(tmp, path);
  return { h, bytes: text.length };
}

export function readSnapshot(path, net) {
  if (!existsSync(path)) return null;
  try {
    const s = JSON.parse(readFileSync(path, 'utf8'));
    if (s?.v !== SNAP_VERSION || s.net !== net || !Number.isSafeInteger(s.h) || s.h < 1 || typeof s.seal !== 'string' || !s.state?.lattice) return null;
    return s;
  } catch { return null; }
}

// All ids of pool objects the checkpoint treats as final (no need to check them again on start).
export function finalIdsOf(snap) {
  const st = snap.state;
  const ids = new Set(st.lattice.order);
  for (const f of ['finalGuardIds', 'finalGovIds', 'finalRankIds', 'finalProfileIds', 'finalUndos', 'finalEvidence', 'finalEscrowIds', 'finalTokenIds', 'finalRandIds']) for (const id of st[f]?.$s ?? []) ids.add(id);
  return ids;
}

// Put the state from the checkpoint into the node. objectOf(id) — the object from the pool.
export function restoreState(node, snap, objectOf) {
  const st = snap.state;
  node.final = latticeFrom(st.lattice, node.config.genesis, objectOf);
  for (const f of STATE_FIELDS) {
    if (!(f in st)) throw new Error(`the checkpoint has no field ${f}`);
    node[f] = decode(st[f]);
  }
  node.finalProfiles = new Map([...node.finalProfiles].map(([a, z]) => {
    const p = objectOf(z);
    if (!p) throw new Error(`no profile ${z.slice(0, 12)}… in the pool`);
    return [a, p];
  }));
}
