# xchain

**xchain** is a post-quantum blockchain, written from scratch: the network of the coin **XPC**.
No fork of another chain, no third-party packages. The node, the wallet and the SDK use only Node.js and its
built-in `crypto` module (OpenSSL 3.5).

[![tests](https://github.com/tutu4881/xchain-node/actions/workflows/test.yml/badge.svg)](https://github.com/tutu4881/xchain-node/actions/workflows/test.yml)

- **The network now, explorer, docs:** https://xchaincorex.com
- **Run a validator:** [VALIDATORS.md](VALIDATORS.md)
- **Build a service on it (accounts, sign-in, payments):** [sdk/README.md](sdk/README.md)
- **Releases (node package and console wallet, signed):** [GitHub Releases](https://github.com/tutu4881/xchain-node/releases)

## What it is

| | |
|---|---|
| Signatures | hybrid **Ed25519 + ML-DSA-87** (FIPS 204): an action is valid only when both halves are valid |
| Node-to-node channel | **X25519 + ML-KEM-1024** (FIPS 203) key exchange, AES-256-GCM |
| Hash | SHA-384: action ids, addresses, seals, proof of work |
| Accounts | 256-bit secret, 24 recovery words; address `x` + 48 hex characters; optional nick |
| Consensus | proof of stake: validators take turns to propose a seal, a seal is final with votes of more than ⅔ of the stake |
| Ledger | a lattice of signed actions, sealed in order by the validators; checkpoints let a new node start fast |

What you can do on it today:

- **Pay:** transfers that settle in seconds, undo window for the sender, nicks instead of addresses.
- **Stake:** delegate to a validator, earn a share of every seal, governance votes weighted by stake.
- **Tokens:** create your own token, a built-in exchange with on-chain offers (atomic swaps between tokens).
- **Protocol 4** (switches on after the network votes for version 4): hash-locked payments for swaps with other
  chains, multisig vaults, subscriptions (pull payments) and scheduled payments.
- **Messages:** end-to-end encrypted with ML-KEM-1024, addressed by nick.

Full specification (what is signed, digests, sizes, limits): https://xchaincorex.com/spec

## Quick start

Needs **Node.js 24** or newer (ML-DSA and ML-KEM in its OpenSSL). Nothing to install.

```sh
node cli.mjs start              # a fresh local 5-node test network, panel at http://127.0.0.1:9190
node test/chain.test.mjs        # the rules, without a network
```

Join the main network as a validator: [VALIDATORS.md](VALIDATORS.md).

### Console wallet

One command installs it (it fetches Node.js if there is none, checks the wallet against the release key and adds
the `xchain` command). Any of these works; the installer tries every mirror and takes only a copy the release key
signed, so it does not matter which one answers:

```sh
irm https://xchaincorex.com/x | iex                                      # Windows (PowerShell)
irm https://github.com/tutu4881/xchain-node/raw/main/x.ps1 | iex
irm https://<any xchain node>/x | iex
curl -fsSL https://xchaincorex.com/x.sh | sh                             # Mac, Linux
curl -fsSL https://github.com/tutu4881/xchain-node/raw/main/x.sh | sh
curl -fsSL https://<any xchain node>/x.sh | sh
```

Every node serves the wallet from the newest signed release it keeps (`GET /wallet/xchain.mjs`,
`/wallet/xchain-cli.json`), so it stays available while one node is up. By hand: one file, no dependencies. Download `xchain.mjs` and `xchain-cli.json` from
[Releases](https://github.com/tutu4881/xchain-node/releases) and check the copy before you trust it with a wallet:

```sh
node xchain.mjs verify xchain.mjs xchain-cli.json   # signed by the xchain release key? works offline
node xchain.mjs                                     # the wallet: create or restore, send, stake, tokens, swaps
```

Or build it yourself from this repository: `node tools/pack-cli.mjs out` (sources in `app/` and `sdk/`).
The wallet does not take a node's word for anything that matters. It pins the network id, compares answers when it
knows more than one node, and checks the validators' signatures on seals itself (a light client): starting from a
checkpoint built into the release, it follows every change of the validator set, so a node cannot show it a seal
the real validators did not sign. `xchain check <id>` shows the certificate behind a payment, `xchain audit <who>`
checks where an account's coins came from, `xchain doctor` reports on the wallet, the nodes and the clock.
The wallet also remembers spare nodes the network tells it about, so it keeps working if its usual node is gone.

## Check it yourself

- **NIST test vectors:** `node test/acvp.test.mjs` runs the browser implementations of ML-DSA-87 and ML-KEM-1024
  (`sdk/xcrypto.mjs`, `sdk/mlkem.mjs`) against NIST's ACVP vectors (265 cases). Nodes use OpenSSL through Node.js.
- **The live network:** `node tools/verify-pq.mjs` (one file, only `node:crypto`) verifies the latest validator
  certificate and transfers, each signature half on its own; `--export dir` writes files for `openssl pkeyutl -verify`.
- **A release:** every release manifest is signed with the release key pinned in `src/release-pub.json`; nodes refuse
  anything else, wherever it was downloaded from.

## Releases and updates

A release is the node package plus a manifest signed by the release key. Nodes find releases on the project site,
on this repository's Releases page, and from each other: every node keeps the newest signed release and passes it to
its peers over the encrypted channel, so updates spread even if every website is down. A node installs a release only
24 hours after it was signed and only if the signature and SHA-384 check out; if the new build fails to start three
times, it goes back to the previous one. Details: [VALIDATORS.md](VALIDATORS.md#6-updates), `src/update.mjs`.

## Layout

| Path | What |
|---|---|
| `node.mjs` | one node: P2P over TCP, HTTP API (local by default) |
| `cli.mjs` | join a network, run a local test network, operator commands, network test suites |
| `wallet.mjs` | encrypted wallets for operators: send, nick, stake, governance, guardians |
| `app/` | the console wallet (`xchain.mjs`), packed into one file by `tools/pack-cli.mjs` |
| `src/` | the protocol: actions, lattice, seals, consensus, stake, governance, nicks, tokens, escrow, P2P, releases |
| `sdk/` | the library services use to create accounts and sign actions in a browser or on a server |
| `web/` | the browser wallet |
| `test/` | rule tests without a network: `node test/<name>.test.mjs` |

## Tests

```sh
for t in chain open tools ranks swap launch sync-budget msg release-share fuzz acvp; do node test/$t.test.mjs || break; done
```

The same run on every commit: [.github/workflows/test.yml](.github/workflows/test.yml).

## Security

No independent audit has been published yet. The browser implementations of ML-DSA and ML-KEM are not constant-time
(nodes use OpenSSL's). Found a vulnerability? Please report it privately (Security tab → Report a vulnerability), not in a public issue.

## License

Apache License 2.0: see [LICENSE](LICENSE) and [NOTICE](NOTICE). Copyright 2026 xchain contributors.
