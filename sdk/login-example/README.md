# Sign in with xchain: example site

A complete site with "Sign in with xchain" in two files, `server.mjs` and `index.html`, with no dependencies.
It uses `../login.mjs` and `../xcrypto.mjs`.

```sh
node sdk/login-example/server.mjs        # then open http://localhost:8088
```

- **Sign in with xchain** opens the web wallet (xchaincorex.com/login) in a small window. The person approves,
  and the page gets the proof and passes it to the server.
- **Use the console wallet** shows `xchain login xl1.…`. The console wallet signs it and posts the proof to
  `/xchain/callback` itself.

In both cases the server checks the proof (domain, one-time nonce, Ed25519 and ML-DSA-87). Only the browser that
started the request gets the session.

To use it on your own site:

1. Copy this folder together with `login.mjs` and `xcrypto.mjs`.
2. Set `SITE_DOMAIN` (the host in the address bar) and `SITE_ORIGIN` (`https://…`).
3. Replace the in-memory `sessions` map with your own users and sessions.

Your pages that open the wallet must not send `Cross-Origin-Opener-Policy: same-origin`
(`same-origin-allow-popups` is fine), or the wallet window cannot answer.

The test is `node test/login-example.test.mjs`. The full description is in [LOGIN.md](../../LOGIN.md).
