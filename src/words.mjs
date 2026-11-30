// xchain · 24 recovery words
//
// Wallet secret (256 bits) + 8 checksum bits = 264 bits = 24 words of 11 bits.
//
// The word list is our own: 2048 made-up words of 5 Latin letters (consonant-vowel-consonant-vowel-consonant:
// «bakor», «mizet»…). They are easy to say and write down in any language.
// The key property of the list: ANY two words differ in at least two letters. So a single typo
// gives a «non-word» — the wallet sees it, suggests the right word and checks it with the checksum.
//
// The list is built deterministically (order by the word's hash, greedy selection), and its fingerprint is pinned
// as a constant: if the code ever changes and the list comes out different, the module refuses to work.

import { createHash } from 'node:crypto';

const CONS = 'bdfgklmnprstvz'; // no c/q/x/y/h/j/w — they are easy to confuse or are pronounced differently
const VOW = 'aeiou';
export const WORD_COUNT = 24;
const BITS = 11;
const LIST_SIZE = 2 ** BITS;
const ENTROPY_BYTES = 32;
export const WORDLIST_FINGERPRINT = 'ecbb8c85'; // first 8 hex of the list's sha384 (checked on load)

const sha = (s) => createHash('sha384').update(s).digest();

function buildList() {
  const all = [];
  for (const a of CONS) for (const b of VOW) for (const c of CONS) for (const d of VOW) for (const e of CONS) all.push(a + b + c + d + e);
  const key = new Map(all.map((w) => [w, sha('xchain/words/order|' + w).toString('hex')]));
  all.sort((x, y) => (key.get(x) < key.get(y) ? -1 : 1));
  // Distance ≥ 2: a word is skipped if it differs from an already taken one in a single letter.
  const masks = new Set();
  const out = [];
  for (const w of all) {
    const ms = [...w].map((_, i) => w.slice(0, i) + '?' + w.slice(i + 1));
    if (ms.some((m) => masks.has(m))) continue;
    ms.forEach((m) => masks.add(m));
    out.push(w);
    if (out.length === LIST_SIZE) break;
  }
  return out.sort();
}

export const WORDS = buildList();
const INDEX = new Map(WORDS.map((w, i) => [w, i]));
export const wordlistFingerprint = () => sha(WORDS.join(' ')).toString('hex').slice(0, 8);

const checksumByte = (entropy) => sha(Buffer.concat([Buffer.from('xchain/words/v1|'), entropy]))[0];

export function toWords(entropy) {
  if (!Buffer.isBuffer(entropy) || entropy.length !== ENTROPY_BYTES) throw new Error('the secret must be 32 bytes');
  let bits = '';
  for (const b of entropy) bits += b.toString(2).padStart(8, '0');
  bits += checksumByte(entropy).toString(2).padStart(8, '0');
  const out = [];
  for (let k = 0; k < WORD_COUNT; k++) out.push(WORDS[parseInt(bits.slice(k * BITS, (k + 1) * BITS), 2)]);
  return out;
}

function decode(words) {
  let bits = '';
  for (const w of words) bits += INDEX.get(w).toString(2).padStart(BITS, '0');
  const entropy = Buffer.alloc(ENTROPY_BYTES);
  for (let k = 0; k < ENTROPY_BYTES; k++) entropy[k] = parseInt(bits.slice(k * 8, k * 8 + 8), 2);
  const sum = parseInt(bits.slice(256, 264), 2);
  return { entropy, ok: sum === checksumByte(entropy) };
}

// Words from the list that differ from w in one letter (candidates for fixing a typo).
export function nearWords(w) {
  if (w.length !== 5) return WORDS.filter((x) => x.startsWith(w.slice(0, 3))).slice(0, 5);
  const out = [];
  for (let i = 0; i < 5; i++) for (const ch of CONS + VOW) {
    const v = w.slice(0, i) + ch + w.slice(i + 1);
    if (v !== w && INDEX.has(v)) out.push(v);
  }
  return out;
}

// Text of 24 words → secret. Fixes one typo by itself (when unambiguous), explains anything else.
// Returns { entropy, fixed: [{ at, was, now }] }.
export function fromWords(text) {
  const words = String(text ?? '').toLowerCase().trim().split(/[\s,;.-]+/).filter(Boolean);
  if (words.length !== WORD_COUNT) throw new Error(`${WORD_COUNT} words needed, got ${words.length}`);
  const unknown = words.map((w, i) => (INDEX.has(w) ? -1 : i)).filter((i) => i >= 0);
  if (unknown.length > 1) throw new Error(`unknown words: ${unknown.map((i) => `#${i + 1} «${words[i]}»`).join(', ')}`);
  if (unknown.length === 1) {
    const i = unknown[0];
    const fits = nearWords(words[i]).filter((v) => decode(words.map((w, k) => (k === i ? v : w))).ok);
    if (fits.length === 1) {
      const fixed = words.map((w, k) => (k === i ? fits[0] : w));
      return { entropy: decode(fixed).entropy, fixed: [{ at: i + 1, was: words[i], now: fits[0] }] };
    }
    throw new Error(`word #${i + 1} «${words[i]}» is not in the list${fits.length ? ` — maybe ${fits.join(' or ')}?` : ''}`);
  }
  const r = decode(words);
  if (!r.ok) throw new Error('the words fail their checksum: check the order and spelling');
  return { entropy: r.entropy, fixed: [] };
}

export const looksLikeWords = (s) => /^[a-z\s,;.-]+$/i.test(String(s ?? '').trim()) && String(s).trim().split(/[\s,;.-]+/).length > 5;

if (wordlistFingerprint() !== WORDLIST_FINGERPRINT && process.env.XCHAIN_WORDLIST_PRINT !== '1') {
  throw new Error(`the word list changed (${wordlistFingerprint()} ≠ ${WORDLIST_FINGERPRINT}): not allowed, old 24 words would stop opening wallets`);
}
