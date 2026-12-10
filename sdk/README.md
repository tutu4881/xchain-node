# xchain SDK — accounts and payments for any service

The chain is the core; a site or app is a service on top of it.
This folder is everything a service needs to let people create xchain accounts, sign in and pay. **No dependencies, no build step, no framework required.**

| File | Runs in | What it is |
|---|---|---|
| `xchain.mjs` | browser (and Node ≥ 24) | Accounts, backups, nicks, transfers, history, sign-in proof |
| `xcrypto.mjs` | browser (and Node) | Crypto used by `xchain.mjs` (SHA-2, SHAKE, ML-DSA-87, Ed25519 via WebCrypto). Don't call it directly |
| `server.mjs` | site backend, Node ≥ 24 | "Sign in with xchain": challenges, proof check, session tokens |
| `example.html` | browser | Minimal working shell that uses every call (open http://127.0.0.1:9190/example) |
| `test.mjs` | Node | `node sdk/test.mjs` — 32 checks against the running test network |

## Principles the site must keep

1. **The secret never leaves the user's device.** Never send words, parts, key files or passwords to the server. The server only ever sees the address, the @nick and signed proofs.
2. **No email, no phone, no name.** There is nothing to collect, so nothing can leak, and nobody (including the site owner) can link an account to a person.
3. **No third-party requests on pages that touch accounts**: no analytics, CDN fonts, trackers or external scripts. They could read the secret from the page.
4. **Translate by error code**, not by message: every failure is `XChainError` with `.code` (list below).
5. Amounts are **units**: `1 XPC = 1000 units`. Show them with `formatXPC(units)`, read input with `parseXPC('2.5')`.

## Quick start (browser)

```js
import { Account, XChain, formatXPC, XChainError } from '/sdk/xchain.mjs';

const chain = new XChain({ nodes: ['https://node1.example', 'https://node2.example'] }); // tried in order
const info = await chain.info(); // { net, ticker, unit, work, feeAddress, nickFee, nickWork, reserved, dev, height }

// Sign up
const me = await Account.create();
me.address;          // 'x' + 48 hex — public, safe to show
me.words();          // 24 words — the master code
me.parts();          // [{ n: 1, words }, { n: 2, words }, { n: 3, words }] — any two restore
await me.keyFile(pw) // { filename: 'xchain-1a2b3c4d.xkey', text } — encrypted file for a USB stick
me.checkWords({ 4: 'bakor', 11: 'mizet', 20: 'tolep' }) // backup check (indexes 0..23)
me.checkPart(2, { 0: '…', 7: '…' })                     // same for a part

// Keep it on this device (encrypted with a short device password)
localStorage.setItem('acc', JSON.stringify(await me.lock(devicePassword)));
const again = await Account.unlock(JSON.parse(localStorage.getItem('acc')), devicePassword);

// Restore elsewhere
const { account, fixed } = await Account.fromWords(text); // fixes one typo by itself → fixed: [{ at, was, now }]
await Account.fromParts([partA, partB]);
await Account.fromKeyFile(fileText, password);

// Use it
const a = await chain.account(me.address); // { address, nick, balance, pending }  (units)
await chain.history(me.address, { limit: 20 }); // [{ id, time, kind, dir, from, to, fromNick, toNick, amount, nick, state }]
await chain.nickStatus('olena');          // { name, status: 'free'|'taken'|'reserved'|'invalid', price, extraWorkBits }
const r = await chain.claimNick(me, 'olena', { onProgress: (attempts) => {} });
await chain.waitFinal(r.id);              // 'final' or throws REJECTED / TIMEOUT
await chain.send(me, '@olena', '2.5');    // or an x… address; amount as XPC string or { units }
await chain.resolve('@olena');            // → address
```

**Timing on a normal PC:** create/restore ≈ 5 ms, signature ≈ 10 ms, proof-of-work ≈ 0.2–3 s (short nicks more — anti-bot).
Show a progress bar from `onProgress` (expected attempts ≈ `2 ** bits`).

## Sign-up UX that the SDK is built for

1. **Create** → show the address and "no nick yet".
2. **Save the code**: let the user pick one or several:
   - **24 words on paper** (recommended; offer a printable card; warn: no screenshots, no notes apps);
   - **key file for a USB stick** (`keyFile(password)`, ≥ 10 chars; useless without the password);
   - **3 parts, any two open the account** (`parts()`; e.g. home / trusted person / USB; one part reveals nothing);
   - hardware key (YubiKey / passkey) — planned, show as "soon".
3. **Check**: ask 3 random words (`checkWords`) or words of part 2 (`checkPart`), or re-open the key file. Don't continue until it matches.
4. **This device**: device password → `lock()` into `localStorage`, or "don't save" (session only, for shared computers).
5. **Account**: balance, receive (address), send (@nick or address), buy a nick for 1 XPC (live `nickStatus` while typing).
6. **Restore**: 24 words / two parts / key file.

A full Ukrainian reference UI of exactly this flow is `web/wallet.html` (http://127.0.0.1:9190/wallet). An English minimal one is `sdk/example.html`.

## Sign in with xchain (site backend)

The site's own account system = the chain address. No passwords stored, nothing to reset.

```js
// server (Node ≥ 24)
import { Challenges, verifyLogin, issueSession, readSession } from './sdk/server.mjs';
const challenges = new Challenges({ domain: 'example.com' });          // must equal the site's domain
const SECRET = process.env.SESSION_SECRET;                               // ≥ 32 random bytes

GET  /auth/challenge → res.json(challenges.create())                     // { domain, nonce, issuedAt }
POST /auth/login     → const { proof } = body;
                       if (!challenges.consume(proof.nonce)) return 401;  // one-time, 5 min
                       const v = verifyLogin(proof, { domain: 'example.com' });
                       if (!v.ok) return 401 (v.error);
                       setCookie('xs', issueSession(v.address, SECRET), { httpOnly, sameSite: 'strict', secure });
GET  /auth/me        → readSession(cookie.xs, SECRET)                    // { address, expires } or null

// browser
const challenge = await (await fetch('/auth/challenge')).json();
const proof = await me.signLogin(challenge);
await fetch('/auth/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ proof }) });
```

`verifyLogin` errors: `NOT_A_LOGIN_PROOF`, `WRONG_DOMAIN` (a proof for another site can't be replayed here), `EXPIRED`, `KEY_ADDRESS_MISMATCH`, `BAD_SIGNATURE`.
A login proof can never be used as a transfer (different signed prefix). For a nick next to the user, the server asks a node: `GET /account/<address>` → `nick`.
`Challenges` keeps nonces in memory — use Redis/DB if the site runs on several servers. Proofs are ~15 KB (post-quantum signatures), allow that body size.

## Error codes (`XChainError.code`)

| Code | When |
|---|---|
| `INVALID_AMOUNT` | amount isn't a positive XPC number with ≤ 3 decimals |
| `INVALID_WORDS` | words aren't a valid code (`.detail` says which word) |
| `INVALID_PARTS` | not two different valid parts |
| `NOT_A_KEY_FILE`, `BAD_PASSWORD`, `WEAK_PASSWORD` | key file / device password problems |
| `INVALID_ADDRESS`, `INVALID_RECIPIENT`, `NICK_NOT_FOUND`, `SELF_SEND` | recipient problems |
| `INVALID_NICK`, `NICK_TAKEN`, `NICK_RESERVED` | nick purchase |
| `INSUFFICIENT_FUNDS` (`.need`, `.have`), `TOO_FRAGMENTED` | balance |
| `BUSY` | network asks for more work right now — retry |
| `REJECTED` (`.detail`), `TIMEOUT` | the network refused / didn't seal in time |
| `NODE_UNAVAILABLE`, `NO_NODES` | no node answered |

## Node side (for whoever runs nodes)

- Allow the site's origin: `XCHAIN_ORIGINS=https://example.com,http://localhost:5173 node cli.mjs start`. Sites can read and submit signed objects; test/debug commands stay closed to them.
- Endpoints the SDK uses: `GET /chain`, `/account/:addr`, `/history/:addr|@nick?limit=`, `/nick/:name`, `/work`, `/x/:id`, `POST /x`.

## Honest limits (today)

- Runs against the **local test network** only. Public nodes need the storage rewrite and network hardening first (see the main README).
- Anonymity is **pseudonymous**: transfers between addresses are public on the chain; a node sees the IP of a request (plan: nodes without IP logs, Tor access).
- How a brand-new user gets the first 1 XPC for a nick on the real network is **not decided yet** (test network: `/api/faucet` in the panel).
- The browser ML-DSA is our own code, checked against OpenSSL byte-for-byte but **not externally audited**; it is not constant-time.
- `history` scans the node's memory — fine for now, needs an index for a big network.
