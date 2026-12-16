// xchain · the console wallet, packed three ways:
//   node tools/pack-cli.mjs <out dir>
//     <out>/xchain.mjs          ONE file: the app and the SDK it uses (copy it anywhere, run `node xchain.mjs`)
//     <out>/xchain-cli/         the npm package (bin "xchain"):  npm i -g ./xchain-cli   or   npm publish
//     <out>/xchain.mjs.sha384   its checksum
// Both carry the pinned release public key, so `xchain verify <file> <manifest>` can check a copy got from anyone.
// No dependencies: the bundle is made by a tiny module joiner (the SDK modules use only plain import/export forms).
import { readFileSync, writeFileSync, mkdirSync, rmSync, cpSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const OUT = resolve(process.argv[2] ?? join(ROOT, 'dist'));
const read = (f) => readFileSync(join(ROOT, f), 'utf8').replace(/\r\n/g, '\n');
const PINNED = (() => { try { return JSON.parse(read('src/release-pub.json')); } catch { return {}; } })();
const PUB = PINNED.pub ?? null;
const HANDOVERS = Array.isArray(PINNED.handovers) ? PINNED.handovers : [];
const VERSION = /const VERSION = '([^']+)'/.exec(read('app/xchain.mjs'))[1];
const pinPub = (s) => {
  if (!s.includes('const RELEASE_PUB = null;')) throw new Error('pack-cli: RELEASE_PUB placeholder not found');
  if (!s.includes('const RELEASE_HANDOVERS = [];')) throw new Error('pack-cli: RELEASE_HANDOVERS placeholder not found');
  return s.replace('const RELEASE_PUB = null;', () => `const RELEASE_PUB = ${JSON.stringify(PUB)};`).replace('const RELEASE_HANDOVERS = [];', () => `const RELEASE_HANDOVERS = ${JSON.stringify(HANDOVERS)};`);
};

// ---- one file ----
const SDK = ['mlkem', 'xcrypto', 'msg', 'xchain', 'login']; // dependency order
const APP = ['cc-intro', 'cc-sys', 'cc-net', 'cc-ui', 'cc-cmds', 'cc-trust', 'cc-checkpoint', 'cc-light'];          // the command center (app/), dependency order
const id = (m) => '__' + m.replace(/\W/g, '_');
const nodeMods = new Set(); // node: built-ins used inside modules → imported once at the top as namespaces
function wrap(name, src) {
  const names = [];
  src = src.replace(/^import \{([^}]+)\} from 'node:([\w/]+)';$/gm, (_, v, m) => { nodeMods.add(m); return `const {${v.replace(/\bas\b/g, ':')}} = ${id('node_' + m)};`; });
  src = src.replace(/^import \* as (\w+) from '\.\/([\w-]+)\.mjs';$/gm, (_, v, m) => `const ${v} = ${id(m)};`);
  src = src.replace(/^import \{([^}]+)\} from '\.\/([\w-]+)\.mjs';$/gm, (_, v, m) => `const {${v}} = ${id(m)};`);
  src = src.replace(/^import \{([^}]+)\} from '\.\.\/sdk\/([\w-]+)\.mjs';$/gm, (_, v, m) => `const {${v}} = ${id(m)};`);
  src = src.replace(/^import \{([^}]+)\} from '\.\.\/sdk\/([\w-]+)\.mjs';$/gm, (_, v, m) => `const {${v}} = ${id(m)};`);
  src = src.replace(/^export \{([^}]+)\};$/gm, (_, v) => { names.push(...v.split(',').map((x) => x.trim())); return ''; });
  src = src.replace(/^export (async function|function|class|const|let) (\w+)/gm, (_, kw, n) => { names.push(n); return `${kw} ${n}`; });
  if (/^\s*(import|export)\b/m.test(src)) throw new Error(`pack-cli: ${name}.mjs has an import/export form the joiner does not know`);
  return `const ${id(name)} = (() => {\n${src}\nreturn { ${[...new Set(names)].join(', ')} };\n})();\n`;
}
let app = pinPub(read('app/xchain.mjs'));
const shebang = app.startsWith('#!') ? app.slice(0, app.indexOf('\n') + 1) : '';
app = app.slice(shebang.length);
app = app.replace(/^import \{([^}]+)\} from '\.\.\/sdk\/(\w+)\.mjs';$/gm, (_, v, m) => `const {${v}} = __${m};`);
app = app.replace(/^import \{([^}]+)\} from '\.\/([\w-]+)\.mjs';$/gm, (_, v, m) => `const {${v}} = ${id(m)};`);
// node: imports must stay at the top of a module
const nodeImports = app.match(/^import .* from 'node:[^']+';$/gm) ?? [];
app = app.replace(/^import .* from 'node:[^']+';$\n/gm, '');
const mods = [...SDK.map((m) => wrap(m, read(`sdk/${m}.mjs`))), ...APP.map((m) => wrap(m, read(`app/${m}.mjs`)))];
const one = shebang + `// xchain ${VERSION} — the console wallet in one file (app + SDK). Built by tools/pack-cli.mjs; the sources are app/ and sdk/.\n`
  + nodeImports.join('\n') + '\n' + [...nodeMods].map((m) => `import * as ${id('node_' + m)} from 'node:${m}';`).join('\n') + '\n\n' + mods.join('\n') + '\n' + app;

mkdirSync(OUT, { recursive: true });
writeFileSync(join(OUT, 'xchain.mjs'), one);
const sha = createHash('sha384').update(one).digest('hex');
writeFileSync(join(OUT, 'xchain.mjs.sha384'), `${sha}  xchain.mjs\n`);

// ---- npm package ----
const PKG = join(OUT, 'xchain-cli');
rmSync(PKG, { recursive: true, force: true });
mkdirSync(join(PKG, 'app'), { recursive: true });
mkdirSync(join(PKG, 'sdk'), { recursive: true });
writeFileSync(join(PKG, 'app', 'xchain.mjs'), pinPub(read('app/xchain.mjs')));
for (const m of SDK) cpSync(join(ROOT, 'sdk', `${m}.mjs`), join(PKG, 'sdk', `${m}.mjs`));
for (const m of APP) cpSync(join(ROOT, 'app', `${m}.mjs`), join(PKG, 'app', `${m}.mjs`));
writeFileSync(join(PKG, 'package.json'), JSON.stringify({
  name: 'xchain-wallet', version: VERSION, description: 'xchain console wallet: every chain feature (send, stake, vote, escrow deals, P2P offers, tokens, launchpad, guardians, invoices, explorer). Post-quantum keys, any xchain node, no website needed.',
  type: 'module', bin: { xchain: 'app/xchain.mjs' }, files: ['app', 'sdk', 'README.md', 'LICENSE', 'NOTICE'], engines: { node: '>=18' }, license: 'Apache-2.0', keywords: ['xchain', 'wallet', 'cli', 'post-quantum'],
}, null, 2) + '\n');
for (const f of ['LICENSE', 'NOTICE']) cpSync(join(ROOT, 'tools/public', f), join(PKG, f));
writeFileSync(join(PKG, 'README.md'), `# xchain wallet (console)

\`\`\`
npm i -g xchain-wallet     # then: xchain
npx xchain-wallet          # or run it once without installing
\`\`\`

No npm? One file works too: download \`xchain.mjs\` and run \`node xchain.mjs\` (Node.js 18+).

- \`xchain\` — the command center: full screen, live system and network panels, a real command terminal
- \`xchain menu\` — the classic arrow-key screens
- \`xchain expert\` — a command prompt with Tab completion
- \`xchain help\` — every command (\`xchain help stake\` — one section)
- \`xchain <command> … --json\` — machine-readable output for scripts and bots
- read-only commands need no wallet: \`xchain validators\`, \`xchain tx <id>\`, \`xchain account @nick\`, \`xchain gov list\`

Keys stay on this computer (~/.xchain, encrypted with your password). The wallet talks to any xchain node:
\`xchain node add https://…\`. A copy got from anyone can be checked: \`xchain verify xchain.mjs xchain-cli.json\`.
`);
console.log(`✓ ${join(OUT, 'xchain.mjs')} (${(one.length / 1024).toFixed(0)} KB)\n  SHA-384 ${sha}\n✓ npm package in ${PKG}${PUB ? '' : '\n  ! no release key pinned: verify will not work'}`);
