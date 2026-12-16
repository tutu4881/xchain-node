# xchain: technical paper

Version 1 · January 2027 · https://xchaincorex.com/whitepaper

## Abstract

xchain is an independent blockchain written from scratch: its own data model, consensus, storage, network layer
and wallet, with no third-party blockchain framework underneath. Its native currency is XPC. Every signature on
the network is a pair, Ed25519 and ML-DSA-87 (FIPS 204), and an action is valid only when both halves are valid;
every connection between nodes uses X25519 and ML-KEM-1024 (FIPS 203) together. Payments are final after one seal
and are never reverted. Transfers carry no fee; a small proof of work done by the sender's device stands in for it.
Validators are chosen by stake, a seal is final when signatures carrying more than two thirds of the stake agree, and
the supply is capped at 100,000,000 XPC by a rule that no vote can change.

This paper describes the network as it runs: what an account is, how value moves, how seals are made final, how
validators are chosen and paid, how the rules change, and what the network offers to people and services. Every
number here comes from the protocol parameters (`GET /rules` on any node) or the code in the public repository.

## 1. Design principles

- **Final money.** Once an action is in a final seal, it is part of history for good. There are no forks to
  wait out and no probabilistic confirmations.
- **No fee for moving money.** A transfer costs the sender a fraction of a second of computation, not a payment to
  an intermediary.
- **Post-quantum from the first action.** A signature that is safe today but forgeable by a future quantum computer
  would make every past transfer suspect. xchain signs everything with a classical and a post-quantum scheme at once,
  so an attacker has to break both.
- **Verify, do not trust.** A wallet checks the validators' signatures on seals itself (a light client); a node
  checks every action it receives; a release is accepted only with the release key's signature. No party, including
  the project's own sites, has to be believed.
- **The chain is the core; services sit on top.** Websites and applications built on xchain are services. None has
  special rights in the protocol: whatever the first service (xpexpex.com) does, any other can do.

## 2. Accounts and keys

An account is a 256-bit secret. From it the wallet derives an Ed25519 key pair and an ML-DSA-87 key pair; the public
key is the pair of both public halves, and the address is `x` followed by 48 hexadecimal characters (a hash of the
public key). The secret can be kept as:

- **24 recovery words** from a fixed list of 2,048 five-letter words; one mistyped word is corrected automatically;
- **an encrypted key file** opened with a password;
- **three parts**, any two of which restore the secret.

Keys never leave the device. The browser wallet can lock the key with a password or a hardware security key; the
desktop wallet (section 9) keeps it encrypted with a password.

**Nicks.** An address can take a short name (`@name`), bought once for 1 XPC and sellable through signed offers in
which the seller is paid if and only if the buyer receives the nick. Payments can be addressed to a nick.

**Guardians.** An account can name up to five guardians. With guardians set, transfers above a daily limit need a
guardian's co-signature, and if the owner loses every copy of the secret, the guardians can move the account to a
new address; the move runs only after 7 days, during which the owner can cancel it.

## 3. Value and actions

**Numbered units.** 1 XPC is 1,000 units, and every unit has its own number, from #1 to #100,000,000,000. A balance
is a set of ranges of numbered units. Because a transfer names which units move, the history of any coin can be
followed back to genesis and proved (`GET /proof/:n`).

**Actions.** xchain has actions instead of transactions packed into blocks. A transfer (an "X") names the units it
moves and links to two earlier actions: the sender's previous action (the account line, which orders an account's
actions) and the actions the units came from (the token line). Nicks, profiles, guardians, stake, votes, escrow
steps, token operations and fair-random records share the same signed format.

Every action is serialised canonically and hashed: `z = SHA-384(body)`. The signature is both halves over `z`. The
action also carries a small proof of work: a number `i` such that `SHA-384(z:i)` starts with 13 zero bits (up to 16
when the network is busy). A node accepts an action only after checking the network id, the hash, both signatures,
the work, the ownership of every unit and the account's sequence.

**Undo window.** A sender can choose a short window in which a transfer can still be cancelled while it is not
sealed. After the seal it is final.

## 4. Seals and consensus

Valid actions spread to every node and wait in a pool. Validators turn them into history with **seals**: a seal is
the signed, ordered list of actions that become final, with the seal time and the rewards it pays.

1. **Proposal.** For each height and round one validator proposes the seal. The proposer is chosen pseudo-randomly
   in proportion to stake, from a value every node computes the same way.
2. **Prevote and precommit.** Validators check the proposal and vote in two steps.
3. **Finality.** When precommits carrying more than two thirds of the active stake agree, the seal is final. The
   seal together with those signatures is a **certificate** that anyone can verify without trusting the node that
   served it (`GET /cert/:h`).

Every node applies final seals in the same order and arrives at the same state. A seal is produced when there are
actions, and at least once a minute without them (a pulse seal), so that time, rewards and epochs keep moving.

If validators carrying more than one third of the stake are offline or disagree, no seal is produced and nothing
conflicting can become final; the network continues when enough of them return. Safety holds as long as validators
controlling less than one third of the stake act maliciously.

**Light clients.** A wallet starts from a checkpoint built into its release and follows every change of the
validator set (`GET /epochs`), so it can check any seal's certificate itself. A node cannot show such a wallet a
payment the real validators did not sign.

## 5. Validators, staking and rewards

**Joining.** Anyone may run a validator; stake is the only entry ticket. A validator needs at least 1,000 XPC staked
on its key, its own or delegated by others (delegations start at 1 XPC). Staking is an action that locks units to a
validator key; the units stay in the owner's account.

**Epochs.** Every 6 hours the validator set is recalculated from stake: up to 21 validators, largest stakes first.
Once the set has 7 or more validators, no single validator counts for more than 20 % of the weight.

**Rewards.** New XPC is issued only to those who secure the network:

```
per seal:  reward = issuance per year × min(time since previous seal, 60 s) / 1 year
year 1:    4,000,000 XPC; each following year 20 % less
split:     the validator's commission (0-20 %, default 10 %) to the validator;
           the rest to everyone staked on it, in proportion to their stake
```

**Penalties.**

| Situation | Consequence |
|---|---|
| Missing more than 10 % of one's turns in an epoch | no rewards, and out of the next epoch; stake is not taken (see below) |
| Signing two different votes or seals at the same height and round | 20 % of all stake on the validator (own and delegated) is burned; excluded for 90 days |
| Unstaking | units mature for 14 days before they can move; penalties for earlier faults still reach them |

**Fair missed turns (protocol 5).** Up to protocol 4, every round that did not end in a seal counts as a miss for the
validator whose turn it was, even when the whole network was waiting for one large validator to come back, so an
honest validator could lose an epoch for someone else's outage. From protocol 5, a seal that needed three or more
failed rounds counts as a turn or a miss for nobody, and otherwise one seal gives a validator at most one turn and at most one
miss.

## 6. Spam, limits and fees

| Action | Cost | Recipient |
|---|---|---|
| Transfer, stake, vote, profile, escrow step | 0 XPC + proof of work | — |
| New nick | 1 XPC | network wallet |
| Nick sale | 0.5 % of the price | network wallet |
| Issuing a token | 10 XPC | network wallet |

Proof of work is 13 bits at normal times (a phone does it in a fraction of a second) and rises by up to 3 bits when
a node sees heavy traffic. One address may submit at most 10 actions per second. Tokens, launchpads and messenger
relays also lock a refundable deposit (100, 1,000 and 100 XPC), returned when they are closed. Settings and profiles
are open only to accounts holding at least 1 XPC.

## 7. Governance

Anyone with at least 1,000 XPC staked can propose new values for the changeable parameters (fees, limits, durations
within safe bounds) or a new protocol version. Voting lasts 7 days; stake is the weight, and a validator also votes
the stake of delegators who did not vote themselves. A proposal passes when at least 40 % of all stake took part and
"yes" is more than two thirds of "yes" plus "no". An accepted change takes effect 2 days later, time for operators to
update. A node whose code does not understand the new protocol version stops and asks to be updated rather than
follow rules it does not know.

Some rules are outside governance: the 100,000,000 XPC cap and the issuance schedule are not among the changeable
parameters, so no vote can change them.

## 8. Cryptography

| Purpose | Scheme |
|---|---|
| Signatures (actions, votes, seals, releases) | Ed25519 and ML-DSA-87 (FIPS 204), both required |
| Node-to-node key exchange | X25519 and ML-KEM-1024 (FIPS 203), combined |
| Channel encryption | AES-256-GCM |
| Hashing (ids, addresses, seals, proof of work) | SHA-384 |
| Messages between people | ML-KEM-1024, end to end |

Nodes use the platform's OpenSSL through Node.js. The browser and wallet implementations of ML-DSA-87 and
ML-KEM-1024 are tested against NIST's ACVP vectors (265 cases, `test/acvp.test.mjs`). `tools/verify-pq.mjs` checks
the live network's signatures with nothing but `node:crypto`, and can export them for `openssl pkeyutl -verify`.
Exact formats, digests and sizes: https://xchaincorex.com/spec

## 9. Nodes, releases and distribution

A node is light: about one CPU core and half a gigabyte of memory. A new node downloads final seals from its peers
and verifies every certificate before applying it; checkpoints let it start without replaying all history.

**Signed releases.** A release is the node package plus a manifest signed by the release key (hybrid, like every key
in xchain), whose public half is pinned in the code. Nodes find releases on the project site, on the public
repository's Releases page, and from each other: every node keeps the newest signed release and passes it on to its
peers over the encrypted channel, so updates spread even if every website is gone. A node installs a release only
24 hours after it was signed (time to notice and withdraw a bad one), only if the signature and SHA-384 check out,
and goes back to the previous version if the new one fails to start three times.

**Replacing the release key.** The release key can be replaced without trusting anyone new. The old key and the new
key both sign a handover "old to new"; it is pinned in the code and travels with every signed manifest, so a node or
wallet that knows only the first key follows the handovers to today's key. After a handover the old key signs nothing
that counts. Two different handovers from one key are taken as proof that the key was stolen: no release is accepted
until people look.

**The wallet without a website.** The console wallet is one file. It travels inside the signed node package, and
every node serves it (`/x`, `/x.sh`, `/wallet/xchain.mjs`). The one-command installers try every mirror (the
project site, GitHub, any node) and install only a copy signed by the release key, so no mirror can hand out a
changed wallet and no single site has to stay up.

**The desktop wallet.** xchain Wallet is an application for Windows, macOS and Linux with the same light client as
the console wallet. It sends and receives XPC, stakes with validators, trades tokens, signs in to sites, and swaps XPC with
Bitcoin and Ether (section 10). It can also run its own node: an observer that downloads and checks every seal and
then answers the wallet's own questions, so the wallet relies on no outside node. The node is off unless the user
switches it on; on first use the wallet downloads the official Node.js runtime and accepts it only if its SHA-256
matches the value pinned in the wallet's code.

## 10. What runs on xchain

- **Payments** with memos and payment links (`xchain:pay?to=…&amount=…&memo=…`), found by memo through the node API.
- **Escrow:** the buyer pays, the network holds the money, the seller marks the order shipped; the buyer confirms,
  an arbiter settles a dispute, or the seller claims after a quiet period. Nobody else can move it.
- **Tokens:** an account with a nick issues a token with a unique symbol, a supply, an optional cap and optional
  minting, which can be frozen for good.
- **Atomic swaps:** on-chain offers between XPC and tokens; from protocol 4, hash-locked payments for swaps with
  other chains, multisig vaults, subscriptions (pull payments) and scheduled payments.
- **Swaps with Bitcoin and Ether:** two people agree through a swap link; each side locks its coins behind the
  same hash, XPC on xchain and BTC in a Bitcoin hash-time-locked script or ETH in a small open contract. Revealing
  the secret to take one side lets the other side take theirs; if either stops halfway, each lock returns to its
  owner after its deadline. No exchange or other middleman holds the money. The desktop wallet carries out the
  whole exchange; the Ethereum contract runs on a test network today and moves to Ethereum mainnet before swaps there
  are switched on.
- **Launchpads:** tokens sold on bonding curves; **shared payments:** several people paying toward one total.
- **Fair random:** commit the hash of a secret, reveal it after the next final seal; the result depends on the seal
  and can be recomputed by anyone.
- **Messages:** end-to-end encrypted, addressed by nick, carried by relays that anyone with a nick can run.
- **Sign in with xchain:** a site asks for a one-time signed proof instead of an email and a password; the wallet
  signs, the site learns the address (and the nick, balance or stake if it asks). A site can show the request as a
  code to paste or as an `xchain:` link that opens the desktop wallet. Specification: `LOGIN.md`.

From protocol version 3 on there are no ranks or permissions in the protocol: anyone with a nick can do all of the
above, and refundable deposits hold back spam. The network runs version 1 today; the vote on version 4, which
includes this, has enough votes to pass so far and closes on 18 December 2026 (section 14). Protocol 5 adds fair missed
turns (section 5); swap offers that run out return what they locked by themselves, and every deal, hash lock and
scheduled payment holds at least 1 XPC.

## 11. Supply and distribution

| | XPC |
|---|---|
| Maximum supply (fixed) | 100,000,000 |
| Genesis allocation (25 November 2026) | 80,000,000 |
| Reward pool for validators and stakers | 20,000,000 |

Issuance by year: 4,000,000 in year 1, 3,200,000 in year 2, 2,560,000 in year 3, 2,048,000 in year 4, and 20 % less
each year after, approaching the 20,000,000 pool.

At genesis the 80,000,000 XPC were allocated to one address, the project's genesis address
(`x8914b5737743407680ebbea77064028efd67a2ecea1d31c7`, nick `@x`). In mid-December 2026 it still holds about 99.8 % of
all XPC in existence, part of it staked. The public supply figures treat it as a reserve: circulating supply is the
total minus the reserve addresses listed at https://xchaincorex.com/financial/assets, and machine-readable figures
are at `/api/supply`, `/api/supply/total`, `/api/supply/circulating` and `/api/supply/max`. Every figure is computed
from a public node; anyone can check the balances.

## 12. What the project's own address can and cannot do

The genesis address has these roles in the protocol, and only these:

- it received the genesis allocation;
- it is the **network wallet**: nick fees, the nick-sale fee and token-issue fees go to it;
- it owns a short list of **reserved nicks** (published as hashes in `GET /netconfig`);
- under protocol versions 1 and 2 (the network runs version 1 today) it approves services and ranks; that system is
  switched off from version 3 on, so it ends when the network moves to version 4.

It cannot move another account's XPC, reverse a final seal, change the supply cap, or change rules outside the
governance process. Its stake counts in consensus and governance like any other stake. Concentrated stake is a real
risk for a young network (section 15); spreading stake across independent validators is a stated priority.

## 13. Security model

- An action without both valid signatures, the work, or ownership of its units is rejected by every node.
- A final seal needs signatures carrying more than two thirds of the stake; a validator that signs two conflicting
  votes leaves evidence that any node can submit, and is slashed.
- Nodes reject seals timed more than 10 seconds in the future.
- Wallets pin the network id, compare answers when they know more than one node, and verify certificates themselves.
- Releases and the wallet are accepted only with the release key's signature, wherever they were downloaded from.
- Internal unit, fuzz and live-network tests run on every change. In December 2026 the code went through two full
  reviews by its own developers, and the problems they found were fixed in signed releases. There has been no
  outside audit yet.

## 14. Status and roadmap

| Date | Step |
|---|---|
| 25 November 2026 | Genesis of the main network |
| December 2026 | Console wallet with a light client, Sign in with xchain, signed releases with peer-to-peer distribution |
| 18 December 2026 | The vote on protocol version 4 closes; if accepted, version 4 takes effect on 20 December: open protocol without ranks, hash locks, multisig vaults, subscriptions, scheduled payments |
| Late December 2026 | Vote on protocol version 5 (fair missed turns, offers that expire by themselves); if accepted, it takes effect about 27 December |
| 1 January 2027 | Public mainnet launch. The first final seal with a time on or after 00:00 UTC is recorded as the mainnet start: every node reports it (`mainnet` in `/status`) and the explorers mark it. Source code under the Apache-2.0 license; the desktop wallet for Windows, macOS and Linux |
| 2027 | More independent validators, published audit report, exchange listings, wallets for more platforms, smart services on the open protocol |

Live state at any time: https://xchaincorex.com/status

## 15. Risks

- **Stake concentration.** Today one validator holds more than one third of the stake; until stake is spread wider,
  that validator alone could stop the network from producing seals (it could not forge or reverse them).
- **Young code.** The protocol and its implementation are new and have not been audited by an outside party.
- **Swaps depend on other chains.** A swap with Bitcoin or Ether relies on those networks confirming the locks in
  time, and a person who stays offline past their deadline can lose their side of the swap.
- **Small validator set.** Fewer validators mean less resilience against outages and collusion.
- **Supply concentration.** Most XPC sits at the genesis address; how it is distributed over time affects the market.
- **No guarantee of value.** XPC is the network's internal currency; nothing in this paper is an offer or a promise of
  price or return.

## References

- Source code and releases: https://github.com/tutu4881/xchain-node
- Protocol specification: https://xchaincorex.com/spec
- Documentation: https://xchaincorex.com/docs
- Architecture map: https://xchaincorex.com/architecture
- Sign in with xchain: `LOGIN.md` in the repository
