// xchain · the mainnet start
//
// The network did not restart for mainnet: balances, nicks and history go on. What marks the start is one seal:
// the FIRST final seal (by number) whose time is at or after 1 January 2027, 00:00 UTC. A seal's time is part of
// what the validators sign and vote on, so every node finds the same seal from the seals it already has.
// Nothing here changes consensus: a node without this file only does not show the mark.

import { sealKey } from './seal.mjs';

export const MAINNET_AT = Date.UTC(2027, 0, 1); // 2027-01-01T00:00:00.000Z

// Remembers how far it has looked, so each call only reads the seals added since.
export function mainnetMarker(at = MAINNET_AT) {
  let i = 0, hit = null;
  return function find(seals) {
    // the list was rebuilt (a reload or a resync): start over
    if (i > seals.length || (hit && seals[hit.h - 1]?.seal !== hit)) { i = 0; hit = null; }
    for (; !hit && i < seals.length; i++) if (seals[i].seal.time >= at) hit = seals[i].seal;
    return { at, seal: hit ? { h: hit.h, time: hit.time, key: sealKey(hit) } : null };
  };
}
