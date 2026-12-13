// xchain · what a node spends on serving history and objects to peers (bandwidth is what its operator pays for)
//
// Two separate purses, so strangers cannot use up what the network itself needs:
//   validators  peers that proved the key of a validator of the current set
//   everyone    all other peers together
// Each purse has a limit per day; each peer has a limit per hour. A peer is counted by its place on the internet (ipGroup
// in p2p.mjs), or by its identity when it comes through a proxy: opening a new connection does not give it a new limit.
// Objects that are not sealed yet or were sealed a moment ago («fresh») may go 20 % over both limits: the network needs
// them to go on, and they are few.

const HOUR = 3600_000, DAY = 86_400_000;
const FRESH = 1.2;

export class Budget {
  constructor(peerBytes, dayBytes) {
    this.peerBytes = peerBytes;
    this.dayBytes = dayBytes;
    this.peers = new Map(); // who → { since, bytes }
    this.days = { validators: { since: Date.now(), bytes: 0, warned: false }, everyone: { since: Date.now(), bytes: 0, warned: false } };
  }

  #day(vip) {
    const d = this.days[vip ? 'validators' : 'everyone'];
    if (Date.now() - d.since >= DAY) { d.since = Date.now(); d.bytes = 0; d.warned = false; }
    return d;
  }

  #peer(who) {
    const p = this.peers.get(who);
    if (p && Date.now() - p.since < HOUR) return p;
    const q = { since: Date.now(), bytes: 0 };
    this.peers.delete(who); // to the end: the map is in the order of «since»
    this.peers.set(who, q);
    for (const [k, v] of this.peers) { if (Date.now() - v.since < HOUR && this.peers.size <= 20_000) break; this.peers.delete(k); }
    return q;
  }

  // How many bytes may still go to this peer now.
  left(who, vip = false, fresh = false) {
    const k = fresh ? FRESH : 1;
    return Math.max(0, Math.min(this.peerBytes * k - this.#peer(who).bytes, this.dayBytes * k - this.#day(vip).bytes));
  }

  // Is the day's purse empty; true only once a day (for the log).
  dayIsOver(vip = false) {
    const d = this.#day(vip);
    if (d.bytes < this.dayBytes || d.warned) return false;
    d.warned = true;
    return true;
  }

  spend(who, bytes, vip = false) {
    this.#peer(who).bytes += bytes;
    this.#day(vip).bytes += bytes;
  }
}
