# Sign in with xchain

A site lets people sign in with their xchain account instead of an email and a password. The person
approves the sign-in in their wallet; the wallet signs a one-time request with the account's key; the
site checks the signature and learns the account's address (and its @nick, balance or stake, if it asks).

Nothing is spent, nothing is sent from the account, and no password or recovery words ever reach the site.
The site does not need an xchain node of its own: the signature is checked offline, and the public
details of an account come from any node.

The reference code is one file, `sdk/login.mjs` (next to `sdk/xcrypto.mjs`), with no dependencies.
A complete example site (server and page, no dependencies) is in `sdk/login-example/`: copy it and
replace the session part with your own.
It runs in browsers and in Node.js 20 or newer. Tests: `node sdk/login.test.mjs`.

## Flows

| Where the person signs | How the proof reaches the site |
|---|---|
| The web wallet at xchaincorex.com/login (same computer) | a popup sends it to the site's page (`postMessage`) |
| The console wallet: `xchain login <code>` | the wallet POSTs it to the site's callback |
| A wallet built into the site itself | the page passes it to the site's server |

## 1. The request

The site makes a fresh request for each sign-in:

```json
{
  "kind": "xchain/login-request",
  "v": 1,
  "domain": "shop.example",
  "nonce": "48 hex characters, random",
  "issuedAt": 1797000000000,
  "expiresAt": 1797000300000,
  "callback": "https://shop.example/xchain/callback",
  "statement": "Sign in to Shop",
  "need": { "nick": true, "minXpc": 100, "minStake": 1000 }
}
```

- `domain`: the site's host as it appears in the address bar. Plain host, optional port, nothing else.
- `nonce`: at least 16 random bytes. The site accepts each nonce once.
- `expiresAt`: at most 10 minutes after `issuedAt`; 5 minutes is the default.
- `callback` (optional): an `https` URL on the same host as `domain` (`http` only for localhost and
  `.localhost`/`.test` names). Wallets POST `{ "proof": … }` there.
- `statement` (optional): one line, at most 140 characters, no control or invisible characters.
- `need` (optional): what the account must have. The wallet shows it; the site checks it after sign-in.

A request travels as a code: `xl1.` followed by the base64url of its JSON. The web wallet link is
`https://xchaincorex.com/login#xl1.…`, and the console command is `xchain login xl1.…`.

## 2. The proof

The wallet shows the domain, the statement and the requirements, and asks the person. On "yes" it signs:

```
digest = SHA-384( "xchain/login/v1|" + canon({ kind: "xchain/login", v: 1, domain, nonce, address, issuedAt }) )
u      = Ed25519(digest) ‖ ML-DSA-87(digest)        (hex, 64 + 4627 bytes)
proof  = { kind: "xchain/login", v: 1, domain, nonce, address, issuedAt, pub, u }
```

`canon` is JSON with object keys sorted, no spaces. `pub` is the account's public key (Ed25519 ‖ ML-DSA-87,
32 + 2592 bytes, hex). This is the same format `Account.signLogin` in the SDK has always produced.

## 3. Checking the proof

The site accepts the proof only if all of these hold:

1. `kind` is `xchain/login` and `v` is 1.
2. `domain` is this site's own domain. A proof made for another site is refused.
3. `nonce` and `issuedAt` are those of a request this site made, the request has not expired, and the
   nonce has not been used before.
4. `address` is `x` + the first 48 hex characters of `SHA-384("xchain/address/v2/" + pub)`.
5. Both halves of `u` verify against `pub` over the digest (Ed25519 and ML-DSA-87). One is not enough.

Then, if the request had requirements, the site reads `GET /account/<address>` from a node and compares:
`nick` for `need.nick`; `count / 1000` (XPC) for `need.minXpc`; the units of `unspent` entries with a
`lock` for `need.minStake`.

```js
import { LoginStore, requestCode, requestLink, checkNeeds } from './login.mjs';

const logins = new LoginStore({ domain: 'shop.example', callback: 'https://shop.example/xchain/callback' });

// the page asks for a request: keep `key` in the browser only (an HttpOnly cookie)
app.post('/xchain/start', (req, res) => {
  const { request, key } = logins.create();
  res.cookie('xl', key, { httpOnly: true, secure: true, sameSite: 'lax' });
  res.json({ request, code: requestCode(request), link: requestLink(request) });
});

// a wallet delivers the proof (console wallet), or the page passes it on (web wallet popup)
app.post('/xchain/callback', async (req, res) => res.json(await logins.submit(req.body.proof)));

// the page polls until the request is signed; only the browser holding the key gets the result
app.get('/xchain/status/:nonce', async (req, res) => {
  const r = logins.take(req.params.nonce, req.cookies.xl);
  if (r.state !== 'signed') return res.json(r);
  const who = await checkNeeds(r.address, null, { node: 'https://node.xchaincorex.com' });
  // create or find the user by r.address and start a session here
  res.json({ state: 'signed', address: r.address, nick: who.nick });
});
```

In the browser, with the web wallet:

```js
import { signInWithPopup, openWalletWindow } from './login.mjs';
const win = openWalletWindow();                         // inside the click: browsers block windows opened later
const { request } = await (await fetch('/xchain/start', { method: 'POST' })).json();
const proof = await signInWithPopup(request, { win });  // opens xchaincorex.com/login in it
await fetch('/xchain/callback', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ proof }) });
```

`LoginStore` keeps requests in memory. A site with several servers keeps the same three states
(open, signed, taken) in its database.

## Safety

- The account key never leaves the wallet. The site gets a signature that is valid only for its own
  domain and only for one request.
- The web wallet hands the proof only to a page whose origin is the request's domain, so another site
  that opens the wallet with your site's request gets nothing.
- With the console wallet the proof goes to the callback, which must be on the request's domain. The
  result is handed only to the browser that holds the request's key.
- A site that copies another site's request and shows it as its own can still ask a person to approve it.
  Wallets therefore show the domain first and ask people to sign in only to the site they are on.
- A sign-in proves who holds the key at that moment. A site that needs more (an age, a country) has to
  ask for it separately; xchain accounts carry no personal data.
