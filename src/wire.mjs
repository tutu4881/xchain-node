// xchain · the TCP wire format
//
// Every message is a frame:  [4 bytes: length N][N bytes: JSON]
//
// Messages (field t):
//   HELLO {proto, net, id, port}   the first message from both sides; another network → disconnect
//   PEERS {ports}                  whom I know (peer discovery)
//   INV   {ids}                    which X I have
//   GET   {ids}                    send me these X
//   X     {x}                      the X itself
//   PING / PONG                    «I am alive»

export const PROTO = 'xchain/3'; // 3: encrypted channel (X25519 + ML-KEM-1024, AES-256-GCM), host:port addresses
export const MAX_FRAME = 1 << 20; // 1 MiB per message
export const MAX_PLAIN = 64 * 1024; // a frame before the channel is encrypted (HELLO and KEM are ~5 KB)
export const MAX_DEPTH = 64;        // nesting of [] and {} in a message; ours need less than 10

// No message of the protocol is nested deeper than MAX_DEPTH. Counted on the bytes, before parsing; brackets inside
// strings do not count.
export function tooDeep(buf, max = MAX_DEPTH) {
  let depth = 0, str = false;
  for (let i = 0; i < buf.length; i++) {
    const c = buf[i];
    if (str) { if (c === 0x5c) i++; else if (c === 0x22) str = false; }
    else if (c === 0x22) str = true;
    else if (c === 0x5b || c === 0x7b) { if (++depth > max) return true; }
    else if (c === 0x5d || c === 0x7d) depth--;
  }
  return false;
}

// Any JSON that comes from outside: from a peer or over HTTP.
export function parseJson(buf) {
  if (tooDeep(buf)) throw new Error('nested too deep');
  return JSON.parse(buf.toString('utf8'));
}

export function encode(msg) {
  const body = Buffer.from(JSON.stringify(msg), 'utf8');
  if (body.length > MAX_FRAME) throw new Error('message too large');
  const head = Buffer.alloc(4);
  head.writeUInt32BE(body.length);
  return Buffer.concat([head, body]);
}

// Collects frames from a byte stream (TCP may cut and glue messages any way it likes).
// sealed() → true: frames are already encrypted — the raw body goes to onSealed (p2p.mjs decrypts it).
// plainMax: the largest frame in the clear.
// Every byte is copied once, however small the pieces are.
export class FrameReader {
  constructor(onMessage, onError, onSealed = null, sealed = () => false, plainMax = MAX_FRAME) {
    this.head = Buffer.alloc(4);
    this.headN = 0;
    this.body = null;
    this.bodyN = 0;
    this.onMessage = onMessage;
    this.onError = onError;
    this.onSealed = onSealed;
    this.sealed = sealed;
    this.plainMax = plainMax;
    this.dead = false;
  }
  push(chunk) {
    let at = 0;
    while (!this.dead) {
      if (!this.body) {
        const n = Math.min(4 - this.headN, chunk.length - at);
        chunk.copy(this.head, this.headN, at, at + n);
        this.headN += n; at += n;
        if (this.headN < 4) return;
        const len = this.head.readUInt32BE(0);
        if (len > (this.onSealed && this.sealed() ? MAX_FRAME : this.plainMax)) return this.#die('frame too large');
        this.headN = 0;
        this.body = Buffer.allocUnsafeSlow(len);
        this.bodyN = 0;
      }
      const n = Math.min(this.body.length - this.bodyN, chunk.length - at);
      chunk.copy(this.body, this.bodyN, at, at + n);
      this.bodyN += n; at += n;
      if (this.bodyN < this.body.length) return;
      const body = this.body;
      this.body = null;
      if (this.onSealed && this.sealed()) { this.onSealed(body); continue; }
      let msg;
      try { msg = parseJson(body); } catch { return this.#die('bad JSON'); }
      if (!msg || typeof msg !== 'object' || typeof msg.t !== 'string') return this.#die('message without a type');
      this.onMessage(msg);
    }
  }
  #die(why) {
    this.dead = true;
    this.body = null;
    this.onError(new Error(why));
  }
}
