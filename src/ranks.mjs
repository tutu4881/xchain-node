// xchain · services and ranks (in the chain itself)
//
// The chain is the core. Sites and projects that build on xchain are «services». Each service has people with ranks:
//
//   I   IMPERATOR   only the address config.imperator (the network owner). Access level 1000. Hands out services and ranks.
//                   Has nothing to do with money: no action here moves tokens.
//   II  CONSUL      head of a service. The title is fixed, 1 per service, only the imperator gives it.   level 50–100
//   III PRAEFECTUS  by default up to 2 per service (the post title can be changed).                 level 25–49
//   IV  TRIBUNUS    by default up to 4.                                                             level 10–24
//   V   CURATOR     by default up to 8.                                                             level 1–9
//   a nick without a rank — level 1; no nick — 0.
//
// A service is one of three kinds — by the rank of its head:
//   II-service (head CONSUL):      consul gives III, IV, V; praefectus gives IV, V. Limits and post titles — the consul.
//   III-service (head PRAEFECTUS): praefectus gives only V. The rest, limits and titles — the imperator.
//   IV-service (head TRIBUNUS):    nobody but the imperator gives roles.
// A new service usually gets TRIBUNUS; the imperator promotes the head to PRAEFECTUS, then to CONSUL.
// The access level is changed by whoever can give that rank. A rank cannot be given to someone higher than or equal to oneself.
//
// A rank sits on the ADDRESS (not on the nick): sold the nick — the rank stays. But a rank can only be given to an address with a nick.
// One address — one rank (in one service).
//
//   { v:1, kind:'rank', net, from, op, a:{…}, time, z, u, i }
//
//   apply    { name, url, about }                 application for a service (free; only with a nick; one open per address)
//   approve  { service, head, rank, level }       I: accept an application, choose the head and its rank (2|3|4)
//   reject   { service, reason }                  I: reject an application
//   suspend  { service, reason } / restore { service }   I: suspend / restore
//   close    { service, reason }                  I: close a service — all ranks in it are removed
//   head     { service, to, rank, level }         I: a new head or a new rank for the head (promote / demote)
//   grant    { service, to, rank, level }         give rank 3|4|5
//   level    { service, to, level }               change the access level within the rank
//   revoke   { service, to }                      remove a rank (not from the head)
//   leave    { }                                  give up one's own rank (not the head)
//   titles   { service, titles: { 3?, 4?, 5? } }  custom post titles ('' — back to the standard one)
//   limits   { service, limits: { 3?, 4?, 5? } }  how many people with each rank
//   info     { service, name, url, about }        update the service description (I or consul)
//   caps     { service, add, remove }             I: grant / take single capabilities of a higher type (src/caps.mjs;
//                                                 protocol version 3 and up)
//   relay    { service, url }                     the head: the address of the service's messenger relay (https://…,
//                                                 '' — none). Needs «messenger» (type III and up). Protocol 3+.

import { hash, canon, isHash, isPub, isAddress, verifySig, addressOf } from './crypto.mjs';
import { XError, hasWork, doWork } from './x.mjs';
import { CAP_NAMES, CAPS_VERSION, MAX_GRANTS, hasCap, isHeadOf } from './caps.mjs';

const bad = (m) => { throw new XError(m); };

export const IMPERATOR = 1, CONSUL = 2, PRAEFECTUS = 3, TRIBUNUS = 4, CURATOR = 5;
export const RANK_NAMES = { 1: 'IMPERATOR', 2: 'CONSUL', 3: 'PRAEFECTUS', 4: 'TRIBUNUS', 5: 'CURATOR' };
export const RANK_ROMAN = { 1: 'I', 2: 'II', 3: 'III', 4: 'IV', 5: 'V' };
export const LEVELS = { 1: [1000, 1000], 2: [50, 100], 3: [25, 49], 4: [10, 24], 5: [1, 9] };
export const DEFAULT_LIMITS = { 3: 2, 4: 4, 5: 8 };
export const MAX_LIMIT = 1000;
export const RANK_TTL = 10 * 60_000;       // an action that waited over 10 min is not taken (like votes)
export const MAX_OPEN_APPLICATIONS = 500;   // so applications cannot flood memory

export const OPS = ['apply', 'approve', 'reject', 'suspend', 'restore', 'close', 'head', 'grant', 'level', 'revoke', 'leave', 'titles', 'limits', 'info', 'caps', 'relay'];
const ARGS = {
  apply: ['about', 'name', 'url'],
  approve: ['head', 'level', 'rank', 'service'],
  reject: ['reason', 'service'],
  suspend: ['reason', 'service'],
  restore: ['service'],
  close: ['reason', 'service'],
  head: ['level', 'rank', 'service', 'to'],
  grant: ['level', 'rank', 'service', 'to'],
  level: ['level', 'service', 'to'],
  revoke: ['service', 'to'],
  leave: [],
  titles: ['service', 'titles'],
  limits: ['limits', 'service'],
  info: ['about', 'name', 'service', 'url'],
  caps: ['add', 'remove', 'service'],
  relay: ['service', 'url'],
};

const CONTROL = /[\u0000-\u001f\u007f-\u009f​-‏‪-‮⁦-⁩]/;
const len = (s) => [...s].length;
const text = (s, max, what, min = 0) => {
  if (typeof s !== 'string' || len(s) > max || len(s.trim()) < min || CONTROL.test(s.replace(/\n/g, ''))) bad(`${what}: ${min ? `${min}–` : 'up to '}${max} characters, no invisible ones`);
};
const isServiceId = (s) => typeof s === 'string' && /^[0-9a-f]{16}$/.test(s);
const isUrl = (s) => typeof s === 'string' && /^https:\/\/[a-z0-9.-]+\.[a-z]{2,}(\/[^\s]*)?$/i.test(s) && s.length <= 200;
const rankIn = (r, list) => list.includes(r);
const levelOk = (rank, level) => Number.isSafeInteger(level) && level >= LEVELS[rank][0] && level <= LEVELS[rank][1];

export const isRankOp = (o) => Boolean(o && typeof o === 'object' && o.kind === 'rank');
export const serviceIdOf = (applyZ) => applyZ.slice(0, 16);
export const levelRange = (rank) => LEVELS[rank];

// ───────────── signed object ─────────────

const KEYS = ['v', 'kind', 'net', 'from', 'op', 'a', 'time', 'z', 'u', 'i'].sort().join(',');
const bodyOf = (o) => ({ v: o.v, kind: o.kind, net: o.net, from: o.from, op: o.op, a: o.a, time: o.time });

export function makeRankOp(kp, { net, op, a = {}, time = Date.now() }, work) {
  const body = { v: 1, kind: 'rank', net, from: kp.pub, op, a, time };
  const z = hash(canon(body));
  return { ...body, z, u: kp.sign(z), i: doWork(z, work) };
}

// Checks the object itself (without the network state). Returns the address of whoever acts.
export function checkRankOp(o, work) {
  if (!isRankOp(o) || Array.isArray(o) || Object.keys(o).sort().join(',') !== KEYS) bad('rank action is damaged');
  if (o.v !== 1 || !isHash(o.net) || !isPub(o.from) || !Number.isSafeInteger(o.time) || o.time < 0) bad('rank action is damaged');
  if (!OPS.includes(o.op)) bad('unknown rank action');
  const a = o.a;
  if (!a || typeof a !== 'object' || Array.isArray(a) || Object.keys(a).sort().join(',') !== ARGS[o.op].join(',')) bad(`action ${o.op}: fields ${ARGS[o.op].join(', ') || 'none'}`);
  if ('service' in a && !isServiceId(a.service)) bad('bad service id');
  if ('to' in a && !isAddress(a.to)) bad('bad address');
  if ('head' in a && !isAddress(a.head)) bad('bad head address');
  if ('reason' in a) text(a.reason, 200, 'reason');
  if (o.op === 'apply' || o.op === 'info') {
    text(a.name, 64, 'service name', 2);
    if (!isUrl(a.url)) bad('the service site must be an https://… link, up to 200 characters');
    text(a.about, 500, 'description');
  }
  if (o.op === 'approve' || o.op === 'head') {
    if (!rankIn(a.rank, [CONSUL, PRAEFECTUS, TRIBUNUS])) bad('the head of a service is CONSUL, PRAEFECTUS or TRIBUNUS');
  }
  if (o.op === 'grant' && !rankIn(a.rank, [PRAEFECTUS, TRIBUNUS, CURATOR])) bad('you can give PRAEFECTUS, TRIBUNUS or CURATOR');
  if ('level' in a && a.level !== null && !Number.isSafeInteger(a.level)) bad('access level must be a whole number');
  if (o.op === 'level' && a.level === null) bad('access level must be a whole number');
  if (o.op === 'titles') {
    const t = a.titles;
    if (!t || typeof t !== 'object' || Array.isArray(t) || !Object.keys(t).length || Object.keys(t).some((k) => !['3', '4', '5'].includes(k))) bad('post titles are for ranks 3, 4, 5');
    for (const v of Object.values(t)) if (typeof v !== 'string' || len(v) > 24 || (v && !/^[\p{L}\p{N} ._-]+$/u.test(v))) bad('a post title is up to 24 letters, digits or spaces');
  }
  if (o.op === 'limits') {
    const l = a.limits;
    if (!l || typeof l !== 'object' || Array.isArray(l) || !Object.keys(l).length || Object.keys(l).some((k) => !['3', '4', '5'].includes(k))) bad('limits are for ranks 3, 4, 5');
    for (const v of Object.values(l)) if (!Number.isSafeInteger(v) || v < 0 || v > MAX_LIMIT) bad(`a limit is from 0 to ${MAX_LIMIT}`);
  }
  if (o.op === 'relay' && a.url !== '' && !isUrl(a.url)) bad('the relay address must be an https://… link, up to 200 characters, or empty');
  if (o.op === 'caps') {
    for (const k of ['add', 'remove']) {
      const l = a[k];
      if (!Array.isArray(l) || l.length > MAX_GRANTS || new Set(l).size !== l.length || l.some((c) => !CAP_NAMES.includes(c))) bad(`caps ${k}: a list of capabilities (${CAP_NAMES.join(', ')})`);
    }
    if (!a.add.length && !a.remove.length) bad('caps: nothing to add or remove');
    if (a.add.some((c) => a.remove.includes(c))) bad('caps: the same capability is both added and removed');
  }
  if (hash(canon(bodyOf(o))) !== o.z) bad('the action id (z) does not match its data');
  if (!verifySig(o.from, o.z, o.u)) bad('the action signature is not valid');
  if (!hasWork(o.z, o.i, work)) bad('the action has no proof of work');
  return addressOf(o.from);
}

// ───────────── state ─────────────
// st = { services: Map(id → service), ranks: Map(address → { service, rank, level, since, by }) }
// Values in the maps are NOT changed in place (only replaced), so a copy of the state is two new Maps.

export const emptyRanks = () => ({ services: new Map(), ranks: new Map() });
export const copyRanks = (st) => ({ services: new Map(st.services), ranks: new Map(st.ranks) });

const membersOf = (st, sid) => [...st.ranks].filter(([, r]) => r.service === sid);
const countOf = (st, sid, rank) => membersOf(st, sid).filter(([, r]) => r.rank === rank).length;

// Who can give/remove/change the level of rank `target` in service s.
function mayManage(st, s, actor, target, imperator) {
  if (actor === imperator) return true;
  if (s.status !== 'active') return false;
  const me = st.ranks.get(actor);
  if (!me || me.service !== s.id) return false;
  const head = st.ranks.get(s.head)?.rank;
  if (head === CONSUL) return (me.rank === CONSUL && target >= PRAEFECTUS) || (me.rank === PRAEFECTUS && target >= TRIBUNUS);
  if (head === PRAEFECTUS) return me.rank === PRAEFECTUS && target === CURATOR;
  return false;
}

// Who can change limits, post titles and the description: the imperator; in a II-service — the consul too.
function mayConfigure(st, s, actor, imperator) {
  if (actor === imperator) return true;
  return s.status === 'active' && s.head === actor && st.ranks.get(actor)?.rank === CONSUL && st.ranks.get(actor)?.service === s.id;
}

const svc = (st, id) => st.services.get(id) ?? bad('no such service');

// Apply an action to the state (deterministic; t — seal time). ctx: { imperator, nickOf: Map, work }.
// Throws an error if not allowed. Returns a short summary.
export function applyRank(o, t, st, ctx) {
  if ((ctx?.netVersion ?? 1) >= 3) bad('ranks are gone from protocol version 3: everyone can do everything (deposits instead)');
  const me = checkRankOp(o, ctx.work);
  if (o.time < t - RANK_TTL) bad('expired: sent more than 10 minutes ago');
  const I = ctx.imperator;
  const isI = me === I;
  const a = o.a;
  const onlyI = () => { if (!isI) bad('only IMPERATOR can do this'); };
  const needNick = (addr, who = 'this address has') => { if (!ctx.nickOf.get(addr)) bad(`${who} no nick: ranks are given only to addresses with a nick`); };
  const free = (addr) => {
    if (addr === I) bad('IMPERATOR holds no post in services');
    const r = st.ranks.get(addr);
    if (r) bad(`this address already has the rank ${RANK_NAMES[r.rank]} (one address, one rank)`);
  };
  const lvl = (rank, level) => {
    const v = level ?? LEVELS[rank][0];
    if (!levelOk(rank, v)) bad(`the level of ${RANK_NAMES[rank]} is from ${LEVELS[rank][0]} to ${LEVELS[rank][1]}`);
    return v;
  };
  const setRank = (addr, sid, rank, level) => st.ranks.set(addr, { service: sid, rank, level, since: t, by: me });

  switch (o.op) {
    case 'apply': {
      needNick(me, 'you have');
      if (isI) bad('IMPERATOR does not apply for services');
      const id = serviceIdOf(o.z);
      if (st.services.has(id)) bad('this application already exists');
      const open = [...st.services.values()].filter((s) => s.status === 'applied');
      if (open.some((s) => s.by === me)) bad('you already have an application waiting for a decision');
      if (open.length >= MAX_OPEN_APPLICATIONS) bad('too many applications are waiting for a decision; try later');
      st.services.set(id, { id, name: a.name.trim(), url: a.url, about: a.about.trim(), by: me, status: 'applied', at: t, decidedAt: null, reason: '', head: null, titles: {}, limits: { ...DEFAULT_LIMITS } });
      return { id };
    }
    case 'approve': {
      onlyI();
      const s = svc(st, a.service);
      if (s.status !== 'applied') bad('this application has already been decided');
      needNick(a.head);
      free(a.head);
      st.services.set(s.id, { ...s, status: 'active', decidedAt: t, head: a.head, reason: '' });
      setRank(a.head, s.id, a.rank, lvl(a.rank, a.level));
      return { id: s.id };
    }
    case 'reject': {
      onlyI();
      const s = svc(st, a.service);
      if (s.status !== 'applied') bad('this application has already been decided');
      st.services.set(s.id, { ...s, status: 'rejected', decidedAt: t, reason: a.reason });
      return { id: s.id };
    }
    case 'suspend':
    case 'restore': {
      onlyI();
      const s = svc(st, a.service);
      if (o.op === 'suspend' && s.status !== 'active') bad('only an active service can be suspended');
      if (o.op === 'restore' && s.status !== 'suspended') bad('the service is not suspended');
      st.services.set(s.id, { ...s, status: o.op === 'suspend' ? 'suspended' : 'active', reason: o.op === 'suspend' ? a.reason : '' });
      return { id: s.id };
    }
    case 'close': {
      onlyI();
      const s = svc(st, a.service);
      if (!['active', 'suspended'].includes(s.status)) bad('only an active or suspended service can be closed');
      for (const [addr] of membersOf(st, s.id)) st.ranks.delete(addr);
      st.services.set(s.id, { ...s, status: 'closed', reason: a.reason, head: null, decidedAt: t });
      return { id: s.id };
    }
    case 'head': {
      onlyI();
      const s = svc(st, a.service);
      if (!['active', 'suspended'].includes(s.status)) bad('the service is not active');
      const level = lvl(a.rank, a.level);
      // Nobody but the head may hold a rank equal to or above the head's rank.
      const above = membersOf(st, s.id).filter(([addr, r]) => addr !== s.head && addr !== a.to && r.rank <= a.rank);
      if (above.length) bad(`first take the ranks ${above.map(([, r]) => RANK_NAMES[r.rank]).join(', ')}: they cannot equal the head`);
      if (a.to !== s.head) {
        const cur = st.ranks.get(a.to);
        if (cur && cur.service !== s.id) bad('the new head already has a rank in another service');
        needNick(a.to);
        if (a.to === I) bad('IMPERATOR holds no post in services');
        if (s.head) st.ranks.delete(s.head);
      }
      st.services.set(s.id, { ...s, head: a.to });
      setRank(a.to, s.id, a.rank, level);
      return { id: s.id };
    }
    case 'grant': {
      const s = svc(st, a.service);
      if (!mayManage(st, s, me, a.rank, I)) bad(`you cannot give ${RANK_NAMES[a.rank]} in this service`);
      if (s.status === 'closed' || s.status === 'applied' || s.status === 'rejected') bad('the service is not active');
      const headRank = st.ranks.get(s.head)?.rank;
      if (!headRank || a.rank <= headRank) bad(`the head of this service is ${RANK_NAMES[headRank] ?? '—'}; the rank must be lower`);
      needNick(a.to);
      free(a.to);
      const lim = s.limits[a.rank] ?? DEFAULT_LIMITS[a.rank];
      if (countOf(st, s.id, a.rank) >= lim) bad(`the service already has ${lim} ${RANK_NAMES[a.rank]}: that is the limit`);
      setRank(a.to, s.id, a.rank, lvl(a.rank, a.level));
      return { id: s.id };
    }
    case 'level': {
      const s = svc(st, a.service);
      const r = st.ranks.get(a.to);
      if (!r || r.service !== s.id) bad('this address has no rank in this service');
      if (a.to === s.head ? !isI : !mayManage(st, s, me, r.rank, I)) bad('you cannot change the level of this rank');
      st.ranks.set(a.to, { ...r, level: lvl(r.rank, a.level) });
      return { id: s.id };
    }
    case 'revoke': {
      const s = svc(st, a.service);
      const r = st.ranks.get(a.to);
      if (!r || r.service !== s.id) bad('this address has no rank in this service');
      if (a.to === s.head) bad('only IMPERATOR changes the head (head action), or the service closes');
      if (!mayManage(st, s, me, r.rank, I)) bad('you cannot take this rank');
      st.ranks.delete(a.to);
      return { id: s.id };
    }
    case 'leave': {
      const r = st.ranks.get(me) ?? bad('you have no rank');
      const s = svc(st, r.service);
      if (s.head === me) bad('the head cannot just leave: IMPERATOR appoints a new head');
      st.ranks.delete(me);
      return { id: s.id };
    }
    case 'titles': {
      const s = svc(st, a.service);
      if (!mayConfigure(st, s, me, I)) bad('only IMPERATOR (or the CONSUL of a II-service) renames posts here');
      const titles = { ...s.titles };
      for (const [k, v] of Object.entries(a.titles)) { if (v.trim()) titles[k] = v.trim(); else delete titles[k]; }
      st.services.set(s.id, { ...s, titles });
      return { id: s.id };
    }
    case 'limits': {
      const s = svc(st, a.service);
      if (!mayConfigure(st, s, me, I)) bad('only IMPERATOR (or the CONSUL of a II-service) changes limits here');
      const limits = { ...s.limits };
      for (const [k, v] of Object.entries(a.limits)) {
        const have = countOf(st, s.id, Number(k));
        if (v < have) bad(`the service already has ${have} ${RANK_NAMES[k]}: the limit cannot be lower`);
        limits[k] = v;
      }
      st.services.set(s.id, { ...s, limits });
      return { id: s.id };
    }
    case 'info': {
      const s = svc(st, a.service);
      if (!mayConfigure(st, s, me, I)) bad('only IMPERATOR or the CONSUL of this service changes its description');
      st.services.set(s.id, { ...s, name: a.name.trim(), url: a.url, about: a.about.trim() });
      return { id: s.id };
    }
    case 'caps': {
      if (!((ctx.netVersion ?? 1) >= CAPS_VERSION)) bad(`service capabilities switch on with protocol version ${CAPS_VERSION}`);
      onlyI();
      const s = svc(st, a.service);
      if (!['active', 'suspended'].includes(s.status)) bad('the service is not active');
      const caps = [...(s.caps ?? []).filter((c) => !a.remove.includes(c)), ...a.add.filter((c) => !(s.caps ?? []).includes(c))].sort();
      const { caps: _old, ...rest } = s;
      st.services.set(s.id, caps.length ? { ...rest, caps } : rest); // no field while empty: older services stay byte-identical
      return { id: s.id };
    }
    case 'relay': {
      if (!((ctx.netVersion ?? 1) >= CAPS_VERSION)) bad(`messenger relays switch on with protocol version ${CAPS_VERSION}`);
      if (!isHeadOf(st, a.service, me)) bad('only the head of an active service sets its relay');
      if (!hasCap(st, a.service, 'messenger')) bad('a messenger relay needs a service of type III or higher (or a grant from IMPERATOR)');
      const s = svc(st, a.service);
      const { relay: _old, ...rest } = s;
      st.services.set(s.id, a.url ? { ...rest, relay: a.url } : rest);
      return { id: s.id };
    }
    default:
      bad('unknown action');
  }
}

// ───────────── display ─────────────

// Access level of an address: IMPERATOR 1000, with a rank — its level, a nick — 1, otherwise 0.
export function accessOf(st, address, { imperator, nickOf }) {
  if (address === imperator) return LEVELS[IMPERATOR][0];
  const r = st.ranks.get(address);
  if (r && st.services.get(r.service)?.status === 'active') return r.level;
  return nickOf.get(address) ? 1 : 0;
}

export function titleOf(service, rank) {
  if (rank === IMPERATOR || rank === CONSUL) return RANK_NAMES[rank];
  return service?.titles?.[rank] || RANK_NAMES[rank];
}

export function describeRankOp(o, nameOf, st) {
  const who = nameOf(addressOf(o.from));
  const a = o.a;
  const sname = (id) => (st?.services.get(id)?.name ? `«${st.services.get(id).name}»` : id);
  switch (o.op) {
    case 'apply': return `🏛 ${who} applies for the service «${a.name}» (${a.url})`;
    case 'approve': return `🏛 ${who} approves the service ${sname(a.service)}: head ${nameOf(a.head)}, ${RANK_NAMES[a.rank]}`;
    case 'reject': return `🏛 ${who} rejects the application ${sname(a.service)}`;
    case 'suspend': return `🏛 ${who} suspends ${sname(a.service)}`;
    case 'restore': return `🏛 ${who} restores ${sname(a.service)}`;
    case 'close': return `🏛 ${who} closes ${sname(a.service)}`;
    case 'head': return `🏛 ${who}: the head of ${sname(a.service)} is now ${nameOf(a.to)}, ${RANK_NAMES[a.rank]}`;
    case 'grant': return `🎖 ${who} gives ${nameOf(a.to)} the rank ${RANK_NAMES[a.rank]} in ${sname(a.service)}`;
    case 'level': return `🎖 ${who}: level of ${nameOf(a.to)} is now ${a.level}`;
    case 'revoke': return `🎖 ${who} takes the rank from ${nameOf(a.to)}`;
    case 'leave': return `🎖 ${who} steps down from their rank`;
    case 'titles': return `🎖 ${who} renames posts in ${sname(a.service)}`;
    case 'limits': return `🎖 ${who} changes limits in ${sname(a.service)}`;
    case 'info': return `🏛 ${who} updates the description of ${sname(a.service)}`;
    case 'relay': return `💬 ${who} ${a.url ? `sets the messenger relay of ${sname(a.service)}: ${a.url}` : `removes the messenger relay of ${sname(a.service)}`}`;
    case 'caps': return `🏛 ${who} changes the capabilities of ${sname(a.service)}:${a.add.length ? ` + ${a.add.join(', ')}` : ''}${a.remove.length ? ` − ${a.remove.join(', ')}` : ''}`;
    default: return `🎖 ${who}: ${o.op}`;
  }
}
