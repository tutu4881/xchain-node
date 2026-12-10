// xchain · light client: checking a token without downloading the whole network
//
// A node gives a «proof» for token #n:
//   path  — the X from genesis to the current owner (only those that touched #n)
//   seals — certificates of the seals (seal + votes) that these X went into
//
// The wallet checks everything itself, knowing only the genesis and the validator list:
//   1. every X: signature, work, z; the token line does not break; every sender really owned #n
//   2. every certificate: signature of the seal's author + votes ≥ 2/3 of validators
//   3. which history steps are already under a seal (final), and which are not yet
// Forging a proof without the owners' keys and 2/3 of the validator keys is impossible.
//
// What a proof does NOT show: that #n was not spent later than this node knows.
// So the wallet asks several nodes and compares which X the history ends on.

import { Lattice } from './lattice.mjs';
import { checkSeal, checkCertificate, genesisSet, sealKey } from './seal.mjs';
import { canon } from './crypto.mjs';

// The validator set changes by epoch. The wallet knows only the set from genesis and
// walks the last seals of the epochs: each was signed by the previous set and names the next.
//
// checkpoint = { h, seal, set } — an epoch-change seal the wallet trusts (built into the app, GET /checkpoint).
// Without it, someone who once got hold of former validators' keys (they may have sold their stake already) could
// build another chain of epochs from genesis — and the wallet would believe it. With it, the epoch chain in the proof must
// pass exactly through this seal with this set; a forgery is rejected.
// What the checkpoint does not cover: an old seal (≤ h) with a forged certificate of an old set — for old history
// the wallet still asks several nodes, as before.
export function verifyProof(proof, n, config, { checkpoint = null } = {}) {
  const { genesis, work } = config;
  if (!proof || !Array.isArray(proof.path) || !Array.isArray(proof.seals)) return { ok: false, error: 'proof is damaged' };
  const trace = Lattice.verifyTrace(proof.path, n, genesis.z, work);
  if (!trace.ok) return { ok: false, error: `history: ${trace.error}` };

  // ends = [{ h, set }] — seals that closed an epoch: set applies from height h + 1.
  const ends = [{ h: 0, set: genesisSet(config) }];
  const setFor = (h) => {
    let cur = null;
    for (const e of ends) if (e.h < h) cur = e.set;
    return cur;
  };
  const check = (seal, votes) => {
    const validators = Number.isSafeInteger(seal?.h) ? setFor(seal.h) : null;
    if (!validators) throw new Error(`unknown validator set for seal #${seal?.h}`);
    const ctx = { net: genesis.z, validators };
    checkSeal(seal, ctx);
    checkCertificate(seal, votes, ctx);
  };

  // Epoch seals in turn: each was signed by the previous set and names the next.
  // If the node skipped one, the old set will not confirm the next — the proof fails.
  let lastH = 0;
  for (const { seal, votes } of proof.epochs ?? []) {
    try {
      if (!seal || seal.next === null || !(seal.h > lastH)) throw new Error('not an epoch-change seal (or out of order)');
      check(seal, votes);
    } catch (e) {
      return { ok: false, error: `epoch, seal #${seal?.h ?? '?'}: ${e.message}` };
    }
    ends.push({ h: seal.h, set: seal.next });
    lastH = seal.h;
  }

  if (checkpoint && checkpoint.h > 0) {
    const cp = (proof.epochs ?? []).find((e) => e.seal?.h === checkpoint.h);
    if (!cp) return { ok: false, error: `the proof has no checkpoint seal #${checkpoint.h} (ask for a proof with ?through=${checkpoint.h})` };
    if (sealKey(cp.seal) !== checkpoint.seal) return { ok: false, error: `seal #${checkpoint.h} is not the one in the checkpoint — another chain of epochs` };
    if (canon(cp.seal.next) !== canon(checkpoint.set)) return { ok: false, error: 'the validator set does not match the checkpoint' };
  }

  const sealedAt = new Map(); // X id → seal number
  const byHeight = new Map();
  for (const { seal, votes } of proof.seals) {
    try {
      check(seal, votes);
    } catch (e) {
      return { ok: false, error: `seal #${seal?.h ?? '?'}: ${e.message}` };
    }
    for (const id of seal.xs) sealedAt.set(id, seal.h);
    byHeight.set(seal.h, seal);
  }

  // Was the token born as a reward? Then the seal that minted it must be in the proof and name exactly this reward.
  if (trace.mint) {
    const s = byHeight.get(trace.mint.h);
    const out = s?.mint?.outs?.[trace.mint.i];
    const start = proof.path[0];
    if (!out || out.to !== start.to || JSON.stringify(out.ranges) !== JSON.stringify(start.ranges)) {
      return { ok: false, error: `the reward for seal #${trace.mint.h} is not confirmed by a certificate` };
    }
  }

  const steps = proof.path.slice(1).map((x) => ({ id: x.z, to: x.to, seal: sealedAt.get(x.z) ?? null }));
  const sealed = steps.filter((s) => s.seal !== null).length;
  // If some step is not under a seal, neither are all the steps after it (a seal cannot skip a parent).
  const firstOpen = steps.findIndex((s) => s.seal === null);
  if (firstOpen >= 0 && steps.slice(firstOpen).some((s) => s.seal !== null)) return { ok: false, error: 'the seals do not follow the order of history' };

  return {
    ok: true,
    owner: trace.owner,
    tip: proof.path[proof.path.length - 1].z,
    hops: steps.length,
    sealed,
    final: sealed === steps.length,
    epochs: (proof.epochs ?? []).length,
    mintedAt: trace.mint?.h ?? null,
    steps,
  };
}
