# Running an xchain validator

Validators check every action, take turns proposing seals and sign them. They are anonymous and need nobody's
permission: stake is the only entry ticket. In return they earn the network's issuance.

Live rules and numbers: https://xchaincorex.com/docs#validators · the network now: https://xchaincorex.com/network

## 1. What you need

| | |
|---|---|
| Server | always on, a public TCP port (default 9001). About 1 CPU core and 0.5 GB of memory. |
| Disk | a node that keeps only recent votes grows by about 10 MB a day. |
| Clock | synchronised (NTP). Nodes refuse seals more than 10 seconds in the future. |
| Software | Docker, or Node.js 24 or newer. No npm packages are used. |
| Stake | at least **1,000 XPC** locked on your validator key: your own, or delegated to you by others (from 1 XPC each). |

## 2. Start the node

### With Docker

```sh
curl -LO https://xchaincorex.com/download/xchain-node.tar.gz
tar -xzf xchain-node.tar.gz && cd xchain-node
docker build -t xchain-node .
docker run -d --name xchain --restart unless-stopped \
  -p 9001:9001 \
  -e XCHAIN_ANNOUNCE=YOUR_PUBLIC_IP_OR_HOST:9001 \
  -v xchain-data:/app/data -v xchain-keys:/app/keystore \
  xchain-node
docker logs -f xchain
```

On the first start the node:

1. downloads the public network file (genesis, rules, the starting validators);
2. creates this machine's validator key at `data/validators/node1.json`;
3. connects to the network and catches up: it downloads the final seals and checks every certificate before applying it.

Later restarts continue from `data/`.

### Without Docker

```sh
node cli.mjs join https://xchaincorex.com/api/node
XCHAIN_PEERS=seed.xchaincorex.com:44645 \
XCHAIN_P2P_HOST=0.0.0.0 XCHAIN_ANNOUNCE=YOUR_PUBLIC_IP_OR_HOST:9001 \
XCHAIN_KEEP_VOTES=5000 \
node node.mjs 1
```

Run it under a supervisor (systemd, pm2, or similar) so that it restarts after a crash.

### Settings

| Variable | Meaning |
|---|---|
| `XCHAIN_ANNOUNCE` | the `host:port` other nodes use to reach you. Without it you can only call out. |
| `XCHAIN_PEERS` | nodes to start from, comma-separated `host:port`. Default `seed.xchaincorex.com:44645`. |
| `XCHAIN_P2P_HOST` / `XCHAIN_P2P_PORT` | where the node listens for other nodes. Default `0.0.0.0:9001` in Docker. |
| `XCHAIN_KEEP_VOTES` | keep votes for only the last N seals (at least 64). Omit it to keep the full vote archive. |
| `XCHAIN_JOIN` | the node to fetch the network file from on the first start. |
| `XCHAIN_AUTO_UPDATE` | `0` — do not install new releases (see Updates). |
| `XCHAIN_RELEASE_SHARE` | `0` — do not keep and pass on signed releases to other nodes. On by default. |
| `XCHAIN_UPDATE_URL` | where to look for releases, comma-separated. Default: xchaincorex.com, then its GitHub mirror. |
| `XCHAIN_PUBLIC_API` | only if you serve this node's API to the public over HTTPS: its `https://…` address. Peers pass it on and wallets use it as a spare node. |

The node's HTTP interface listens on `127.0.0.1:9101` inside the machine only. Do not publish it.

## 3. Check that it is in sync

```sh
docker exec xchain node cli.mjs validators
docker exec xchain node -e "fetch('http://127.0.0.1:9101/chain').then(r => r.text()).then(console.log)"
```

Compare the height with https://xchaincorex.com. A node that is behind keeps catching up on its own.

## 4. Stake

Staking locks XPC on your validator key and gives it weight. The key that signs seals stays on the server; the
account holding the XPC can be your normal xchain account.

1. Open a wallet on the node. Use the 24 words of an account you already have, or make a new one:
   ```sh
   docker exec -it xchain node wallet.mjs restore me     # or: node wallet.mjs new me
   docker exec -it xchain node wallet.mjs balance me
   ```
   Wallets are kept encrypted with your password in `keystore/`.
2. Lock at least 1,000 XPC on this node's validator key:
   ```sh
   docker exec -it xchain node wallet.mjs stake me node1 1000
   ```
3. Set your commission (0–20 %, default 10 %). The validator key signs it; it takes effect from the next epoch:
   ```sh
   docker exec xchain node cli.mjs profile node1 --commission 10
   ```
4. Wait for the epoch boundary (every 6 hours). The largest 21 stakes become the set. Your node proves to its peers
   which validator it is; check `node cli.mjs validators` or the Network page.

To leave, `node wallet.mjs unstake me 1000`. Unstaked XPC stays locked for 14 days before it can move, and
penalties for anything done earlier still reach it.

## 5. Rewards and penalties

```
per seal: reward = issuance per year × min(time since the previous seal, 60 s) / 1 year
year 1: 4,000,000 XPC; each next year 20 % less (20,000,000 XPC in total, ever)
split: your commission goes to you; the rest goes to everyone staked on you, by share
```

Rewards arrive with every seal as ordinary, spendable XPC: there is nothing to claim. The stakers' part goes to the
accounts that staked. Your commission goes to the address of the validator key itself (`data/validators/node1.json`;
the validators list shows it under the key's file name). To stake the commission, or move it to your normal account:

```sh
docker exec xchain node cli.mjs stake node1 node1 500     # lock 500 XPC of commission on this validator
docker exec xchain node cli.mjs send node1 @yournick 500   # or send it to your account
```

New stake counts from the next epoch.

| Situation | Consequence |
|---|---|
| Missing more than 10 % of your turns in an epoch | no rewards, and you sit out the next epoch. Stake is not taken. |
| Missed turns while the whole network waited (from protocol 5) | not counted: a seal that needed 3 or more failed rounds counts for nobody, and one seal gives a validator at most one miss. |
| Signing two different votes or seals at the same height and round | 20 % of all stake on you (yours and delegated) is burned; out for 90 days. |

## 6. Updates

The node updates itself. A few times a day it checks for a new release and installs it only if:

- it is signed by the xchain release key (built into the node; a changed file or checksum on the website is refused),
- it was published at least 24 hours ago,
- the download matches the signed SHA-384.

It then restarts on the new code; your data and keys stay where they are. If the new build fails to start three times
in a row, `start.sh` puts the previous one back and never installs that build again. Updates need the node to be
restarted automatically: Docker's `--restart unless-stopped` does it, or run `sh start.sh` under a supervisor.

Where releases come from: xchaincorex.com, its mirror in this repository's
[GitHub Releases](https://github.com/tutu4881/xchain-node/releases), and other nodes. Every node keeps the newest
signed release and passes it to its peers over the encrypted node-to-node channel, so updates keep reaching the
network even if both sites are down. The place does not matter: only the release key's signature does.

To update only by hand, set `XCHAIN_AUTO_UPDATE=0` (for Docker: `-e XCHAIN_AUTO_UPDATE=0`) and download new packages
from the Validators page yourself.

## 7. Operate safely

- **Never run the same validator key on two machines at once.** Two nodes with one key sign different things and
  get slashed. The node keeps a journal of what it has signed, so restarting on the same machine is safe.
- The validator key in `data/validators/node1.json` is not encrypted: it has to sign without a person present.
  Keep the server's disk encrypted, allow SSH by key only, and open only the P2P port.
- Back up `data/validators/node1.json` offline. If you move to a new server, stop the old one first and make sure
  it cannot start again before the new one runs.
- Keep your XPC account's 24 words off the server once the stake is placed, if you can: unstaking needs them.
- Watch your missed turns on https://xchaincorex.com/network.

## 8. Help

Questions and problems: our Discord (link on xchaincorex.com).
