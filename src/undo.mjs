// xchain · undo (↩) — the «anti-X»
//
//   {
//     v: 1, kind: 'undo', net,
//     from:   the sender's key (the same one that signed the X)
//     target: id of the X being undone
//     time:   ms
//     z = hash(everything above), u = signature(z), i = work (as in an X — spam protection)
//   }
//
// Rules (the node checks them, since they need knowledge of the network):
//   • you can undo only your own X and only while it is not under a seal
//   • an X with hold = 0 cannot be undone (the sender chose an instant transfer)
//   • the undo has to reach the nodes while the X's window (time + hold) is still open
//   • undoing an X also undoes everything built on it (further transfers of those tokens, the sender's next X)
//   • the undo also goes into a seal → becomes final

import { hash, canon, isHash, isPub, verifySig, addressOf } from './crypto.mjs';
import { XError, hasWork, doWork } from './x.mjs';

const bad = (m) => { throw new XError(m); };
const UNDO_KEYS = ['v', 'kind', 'net', 'from', 'target', 'time', 'z', 'u', 'i'].sort().join(',');
const bodyOf = (o) => ({ v: o.v, kind: o.kind, net: o.net, from: o.from, target: o.target, time: o.time });

export const isUndo = (o) => Boolean(o && typeof o === 'object' && o.kind === 'undo');

export function makeUndo(kp, { net, target, time = Date.now() }, work) {
  const body = { v: 1, kind: 'undo', net, from: kp.pub, target, time };
  const z = hash(canon(body));
  return { ...body, z, u: kp.sign(z), i: doWork(z, work) };
}

// Checks the object itself. Returns the sender's address.
export function checkUndo(o, work) {
  if (!isUndo(o) || Array.isArray(o)) bad('undo is damaged');
  if (Object.keys(o).sort().join(',') !== UNDO_KEYS) bad('undo has extra or missing fields');
  if (o.v !== 1 || !isHash(o.net) || !isPub(o.from) || !isHash(o.target)) bad('undo is damaged');
  if (!Number.isSafeInteger(o.time) || o.time < 0) bad('bad time');
  if (hash(canon(bodyOf(o))) !== o.z) bad('undo z does not match its data');
  if (!verifySig(o.from, o.z, o.u)) bad('undo signature is invalid');
  if (!hasWork(o.z, o.i, work)) bad('undo has no work');
  return addressOf(o.from);
}
