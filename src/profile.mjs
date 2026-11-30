// xchain · account profile (in the chain itself)
//
//   { v: 1, kind: 'profile', net, from, n, name, bio, commission, time, z, u, i }
//
//   n     — version number of this account's profile (1, 2, 3…): a new version replaces the old one
//   name  — a name in any language, up to 64 characters (not unique)
//   bio   — a description, up to 280 characters
//   commission — null or 0…20: validator commission in % (only for the address of a validator key;
//                applies from the next epoch, the node checks the limit against the network rules)
//
// The nick is separate: it is taken and bought with an ordinary X carrying a nick field (src/nick.mjs), because a nick costs tokens
// and is sold for tokens — this has to happen in one action together with the transfer.
// A profile is signed and carries work, like a transfer. Everything in a profile is public and stays in history forever.

import { hash, canon, isHash, isPub, verifySig, addressOf } from './crypto.mjs';
import { XError, hasWork, doWork } from './x.mjs';

const bad = (m) => { throw new XError(m); };
const KEYS = ['v', 'kind', 'net', 'from', 'n', 'name', 'bio', 'commission', 'time', 'z', 'u', 'i'].sort().join(',');
const bodyOf = (o) => ({ v: o.v, kind: o.kind, net: o.net, from: o.from, n: o.n, name: o.name, bio: o.bio, commission: o.commission, time: o.time });

export const MAX_NAME = 64;
export const MAX_BIO = 280;
const CONTROL = /[\u0000-\u001f\u007f-\u009f​-‏‪-‮⁦-⁩]/; // invisible and text-direction «flipping» characters

export const isProfile = (o) => Boolean(o && typeof o === 'object' && o.kind === 'profile');

const len = (s) => [...s].length; // characters, not bytes

export function makeProfile(kp, { net, n, name = '', bio = '', commission = null, time = Date.now() }, work) {
  const body = { v: 1, kind: 'profile', net, from: kp.pub, n, name, bio, commission, time };
  const z = hash(canon(body));
  return { ...body, z, u: kp.sign(z), i: doWork(z, work) };
}

// Checks the profile itself. Returns the owner's address.
export function checkProfile(o, work) {
  if (!isProfile(o) || Array.isArray(o)) bad('the profile is damaged');
  if (Object.keys(o).sort().join(',') !== KEYS) bad('the profile has extra or missing fields');
  if (o.v !== 1 || !isHash(o.net) || !isPub(o.from)) bad('the profile is damaged');
  if (!Number.isSafeInteger(o.n) || o.n < 1) bad('bad profile version number');
  if (typeof o.name !== 'string' || len(o.name) > MAX_NAME || CONTROL.test(o.name)) bad(`name up to ${MAX_NAME} characters, no invisible characters`);
  if (typeof o.bio !== 'string' || len(o.bio) > MAX_BIO || CONTROL.test(o.bio.replace(/\n/g, ''))) bad(`the bio is up to ${MAX_BIO} characters, no invisible ones`);
  if (o.commission !== null && (!Number.isSafeInteger(o.commission) || o.commission < 0 || o.commission > 100)) bad('commission must be a whole number of percent');
  if (!Number.isSafeInteger(o.time) || o.time < 0) bad('bad time');
  if (hash(canon(bodyOf(o))) !== o.z) bad('the profile id (z) does not match its data');
  if (!verifySig(o.from, o.z, o.u)) bad('the profile signature is not valid');
  if (!hasWork(o.z, o.i, work)) bad('the profile has no proof of work');
  return addressOf(o.from);
}
