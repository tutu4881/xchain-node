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

export function encode(msg) {
  const body = Buffer.from(JSON.stringify(msg), 'utf8');
  if (body.length > MAX_FRAME) throw new Error('message too large');
  const head = Buffer.alloc(4);
  head.writeUInt32BE(body.length);
  return Buffer.concat([head, body]);
}

// Collects frames from a byte stream (TCP may cut and glue messages any way it likes).
// sealed() → true: frames are already encrypted — the raw body goes to onSealed (p2p.mjs decrypts it).
export class FrameReader {
  constructor(onMessage, onError, onSealed = null, sealed = () => false) {
    this.buf = Buffer.alloc(0);
    this.onMessage = onMessage;
    this.onError = onError;
    this.onSealed = onSealed;
    this.sealed = sealed;
    this.dead = false;
  }
  push(chunk) {
    if (this.dead) return;
    this.buf = this.buf.length ? Buffer.concat([this.buf, chunk]) : chunk;
    while (this.buf.length >= 4) {
      const len = this.buf.readUInt32BE(0);
      if (len > MAX_FRAME) return this.#die('frame too large');
      if (this.buf.length < 4 + len) return;
      const body = this.buf.subarray(4, 4 + len);
      this.buf = this.buf.subarray(4 + len);
      if (this.onSealed && this.sealed()) { this.onSealed(Buffer.from(body)); if (this.dead) return; continue; }
      let msg;
      try { msg = JSON.parse(body.toString('utf8')); } catch { return this.#die('bad JSON'); }
      if (!msg || typeof msg !== 'object' || typeof msg.t !== 'string') return this.#die('message without a type');
      this.onMessage(msg);
      if (this.dead) return;
    }
  }
  #die(why) {
    this.dead = true;
    this.onError(new Error(why));
  }
}
