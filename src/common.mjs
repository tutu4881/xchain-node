// xchain · shared by the nodes and the CLI: paths, ports, wallets, network config.

import { readFileSync, mkdirSync, readdirSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join, dirname, resolve } from 'node:path';
import { Keypair, isAddress, isPub, addressOf } from './crypto.mjs';
import { Keystore } from './keystore.mjs';
import { writeSecret } from './secretfile.mjs';

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
export const DATA = process.env.XCHAIN_DATA ? resolve(process.env.XCHAIN_DATA) : join(ROOT, 'data'); // XCHAIN_DATA — another folder (a copy of the network for checks)
export const WALLETS = join(DATA, 'wallets');
export const CONFIG = join(DATA, 'net.json');
export const VALIDATORS = join(DATA, 'validators'); // validator key of node k: validators/node<k>.json
export const KEYSTORE = join(ROOT, 'keystore');     // encrypted wallets (node wallet.mjs); init does not erase them
export const keystore = new Keystore(KEYSTORE);

// Node k:  TCP (xchain network) = 9000+k,  HTTP (control and page, localhost only) = 9100+k
export const MAX_NODES = 9;
export const tcpPort = (k) => 9000 + k;
export const httpUrl = (k) => `http://127.0.0.1:${9100 + k}`;

export function loadConfig() {
  if (!existsSync(CONFIG)) throw new Error('No network here yet. First: node cli.mjs join https://xchaincorex.com/api/node');
  return JSON.parse(readFileSync(CONFIG, 'utf8'));
}

const NAME_RE = /^[a-z0-9_-]{1,32}$/i;

export function saveWallet(kp) {
  mkdirSync(WALLETS, { recursive: true });
  writeSecret(join(WALLETS, `${kp.name}.json`), JSON.stringify(kp.exportSecret(), null, 2));
}

// Demo wallet; if there is none — the validator key (its address receives the commission from rewards).
export function loadWallet(name) {
  if (!NAME_RE.test(name)) throw new Error(`bad wallet name: ${name}`);
  for (const dir of [WALLETS, VALIDATORS]) {
    const p = join(dir, `${name}.json`);
    if (existsSync(p)) return Keypair.fromSecret(JSON.parse(readFileSync(p, 'utf8')));
  }
  throw new Error(`no wallet "${name}" (node wallet.mjs list)`);
}

export function saveValidatorKey(kp) {
  mkdirSync(VALIDATORS, { recursive: true });
  writeSecret(join(VALIDATORS, `${kp.name}.json`), JSON.stringify(kp.exportSecret(), null, 2));
}

// Public keys of the validators whose keys are in data/validators (name = node).
let vkCache = null;
export function listValidatorKeys() {
  if (vkCache && Date.now() - vkCache.at < 3000) return vkCache.list;
  const list = !existsSync(VALIDATORS) ? [] : readdirSync(VALIDATORS)
    .filter((f) => f.endsWith('.json'))
    .map((f) => {
      const kp = Keypair.fromSecret(JSON.parse(readFileSync(join(VALIDATORS, f), 'utf8')));
      return { name: kp.name, pub: kp.pub };
    })
    .sort((a, b) => a.name.localeCompare(b.name, 'en', { numeric: true }));
  vkCache = { at: Date.now(), list };
  return list;
}

export function resolveValidator(nameOrPub) {
  if (isPub(nameOrPub)) return nameOrPub;
  const v = listValidatorKeys().find((x) => x.name === nameOrPub) ?? loadConfig().validators.find((x) => x.name === nameOrPub);
  if (!v) throw new Error(`unknown validator: ${nameOrPub} (node cli.mjs validators)`);
  return v.pub;
}

export function loadValidatorKey(nodeName) {
  const p = join(VALIDATORS, `${nodeName}.json`);
  return existsSync(p) ? Keypair.fromSecret(JSON.parse(readFileSync(p, 'utf8'))) : null;
}

export function listWallets() {
  if (!existsSync(WALLETS)) return [];
  return readdirSync(WALLETS)
    .filter((f) => f.endsWith('.json'))
    .map((f) => {
      const { name, address } = JSON.parse(readFileSync(join(WALLETS, f), 'utf8'));
      return { name, address };
    })
    .sort((a, b) => a.name.localeCompare(b.name, 'en', { numeric: true }));
}

// Demo wallets (data/wallets, no password) + real wallets (keystore, encrypted)
// + validator addresses (their commission goes there). Public data only.
export const allNames = () => [
  ...listWallets(),
  ...keystore.list(),
  ...listValidatorKeys().map((v) => ({ name: v.name, address: addressOf(v.pub) })),
];

export function resolveAddress(nameOrAddress) {
  if (isAddress(nameOrAddress)) return nameOrAddress;
  const w = allNames().find((x) => x.name === nameOrAddress);
  if (!w) throw new Error(`unknown wallet: ${nameOrAddress}`);
  return w.address;
}

export function makeNameOf() {
  let names = new Map();
  let at = 0;
  return (addr) => {
    if (Date.now() - at > 2000) { names = new Map(allNames().map((w) => [w.address, w.name])); at = Date.now(); }
    return names.get(addr) ?? (addr ? addr.slice(0, 9) + '…' : '—');
  };
}
