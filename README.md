# xchain node

The node software of **xchain**, the network of the coin **XPC**. Written from scratch on Node.js 24 with no
third-party packages: only the built-in `crypto` module.

- **Run a validator:** [VALIDATORS.md](VALIDATORS.md)
- **The network now, rules, docs:** https://xchaincorex.com
- **Build on it (accounts, payments, services):** [sdk/README.md](sdk/README.md)

## Cryptography

| | |
|---|---|
| Hash | SHA-384: action ids, addresses, seals, proof of work |
| Signatures | hybrid Ed25519 + ML-DSA-87 (FIPS 204): valid only when both are valid |
| Account secret | 256 bits, 24 recovery words |
| Address | `x` + 48 hex characters |
| Node-to-node | X25519 + ML-KEM-1024 key exchange, AES-256-GCM |

## Layout

| Path | What |
|---|---|
| `node.mjs` | one node: P2P on TCP, a local HTTP interface on 127.0.0.1 |
| `cli.mjs` | join a network, run a local test network, operator commands, test suites |
| `wallet.mjs` | encrypted wallets: send, nick, stake, governance, guardians |
| `src/` | the protocol: actions, seals, consensus, stake, nicks, ranks, escrow, tokens, P2P |
| `sdk/` | the library services use to create accounts and sign actions in the browser or on a server |
| `test/` | rule tests without a network: `node test/chain.test.mjs` and the others |

## Local test network

```sh
node cli.mjs start        # a fresh 5-node test network with short timings and a panel at http://127.0.0.1:9190
```

Many messages and comments are in Ukrainian for now; English is on the way.

## Security

No independent audit has been published yet.
