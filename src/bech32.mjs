// xchain · bech32 (BIP-173) — checks Osmosis addresses (osmo1…) without third-party libraries.
// Used where an Osmosis address must be certainly valid (checksum) before anything is sent to it.

const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

function polymod(values) {
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= GEN[i];
  }
  return chk >>> 0;
}

const hrpExpand = (hrp) => [...[...hrp].map((c) => c.charCodeAt(0) >> 5), 0, ...[...hrp].map((c) => c.charCodeAt(0) & 31)];

// → { hrp, data: [5-bit numbers without the checksum] } or null
export function bech32Decode(s) {
  if (typeof s !== 'string' || s.length < 8 || s.length > 90) return null;
  if (s !== s.toLowerCase() && s !== s.toUpperCase()) return null;
  const str = s.toLowerCase();
  const pos = str.lastIndexOf('1');
  if (pos < 1 || pos + 7 > str.length) return null;
  const hrp = str.slice(0, pos);
  const data = [];
  for (const c of str.slice(pos + 1)) {
    const d = CHARSET.indexOf(c);
    if (d === -1) return null;
    data.push(d);
  }
  if (polymod([...hrpExpand(hrp), ...data]) !== 1) return null;
  return { hrp, data: data.slice(0, -6) };
}

export function bech32Encode(hrp, data) {
  const values = [...hrpExpand(hrp), ...data, 0, 0, 0, 0, 0, 0];
  const mod = polymod(values) ^ 1;
  const chk = [0, 1, 2, 3, 4, 5].map((i) => (mod >>> (5 * (5 - i))) & 31);
  return hrp + '1' + [...data, ...chk].map((d) => CHARSET[d]).join('');
}

// 8 bits → 5 bits (for test addresses)
export function toWords(bytes) {
  let acc = 0, bits = 0;
  const out = [];
  for (const b of bytes) {
    acc = (acc << 8) | b; bits += 8;
    while (bits >= 5) { bits -= 5; out.push((acc >>> bits) & 31); }
  }
  if (bits) out.push((acc << (5 - bits)) & 31);
  return out;
}

// Osmosis account address: osmo1 + 20 bytes (38 characters after «osmo1») or 32 bytes (contracts).
export function isOsmoAddress(s) {
  const d = bech32Decode(s);
  if (!d || d.hrp !== 'osmo') return false;
  const bytes = Math.floor((d.data.length * 5) / 8);
  return bytes === 20 || bytes === 32;
}
