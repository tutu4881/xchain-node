# xchain wallet: one command on Windows, nothing to install by hand.
#   irm https://xchaincorex.com/x | iex
#   irm https://github.com/tutu4881/xchain-node/raw/main/x.ps1 | iex      (the same, if the site is down)
#   irm https://<any xchain node>/x | iex                                    (every node serves it)
# It puts a portable Node.js (if this PC has none) and the wallet into %LOCALAPPDATA%\xchain\app, checks the wallet
# against the xchain release key (not against the place it came from), adds the 'xchain' command and starts the
# wallet. No admin rights. Your keys are kept in %USERPROFILE%\.xchain. More mirrors: $env:XCHAIN_MIRRORS="url1,url2".
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$dir = Join-Path $env:LOCALAPPDATA 'xchain\app'
New-Item -ItemType Directory -Force $dir | Out-Null
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
function Say($t) { Write-Host "  $t" -ForegroundColor Gray }
$mirrors = @()
if ($env:XCHAIN_BASE) { $mirrors += ($env:XCHAIN_BASE.TrimEnd('/') + '/download') }
if ($env:XCHAIN_MIRRORS) { $mirrors += ($env:XCHAIN_MIRRORS -split ',' | ForEach-Object { $_.Trim().TrimEnd('/') } | Where-Object { $_ }) }
$mirrors += @('https://xchaincorex.com/download', 'https://github.com/tutu4881/xchain-node/releases/latest/download', 'https://node.xchaincorex.com/wallet', 'https://github.com/tutu4881/xchain-node/raw/main/wallet')

# 1. Node.js 18+: the one on this PC, the one we fetched before, or a fresh portable copy from nodejs.org
$node = $null
$sys = Get-Command node -ErrorAction SilentlyContinue
if ($sys) { try { if ([int]((& $sys.Source -v) -replace '^v(\d+).*', '$1') -ge 18) { $node = $sys.Source } } catch {} }
if (-not $node) {
  $have = Get-ChildItem $dir -Directory -Filter 'node-v*' -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1
  if ($have -and (Test-Path (Join-Path $have.FullName 'node.exe'))) { $node = Join-Path $have.FullName 'node.exe' }
}
if (-not $node) {
  $arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'x64' }
  $all = Invoke-RestMethod 'https://nodejs.org/dist/index.json'   # a variable first: PowerShell 5 does not unroll the array in a pipe
  $lts = ($all | ForEach-Object { $_ } | Where-Object { $_.lts } | Select-Object -First 1).version
  $name = "node-$lts-win-$arch"
  Say "getting Node.js $lts (portable, ~30 MB)..."
  $zip = Join-Path $dir "$name.zip"
  Invoke-WebRequest "https://nodejs.org/dist/$lts/$name.zip" -OutFile $zip -UseBasicParsing
  $sums = (Invoke-WebRequest "https://nodejs.org/dist/$lts/SHASUMS256.txt" -UseBasicParsing).Content
  $want = ($sums -split "`n" | Where-Object { $_ -match "  $name\.zip$" }) -replace '\s.*$', ''
  if (-not $want -or (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower() -ne $want.Trim().ToLower()) { Remove-Item $zip -Force; throw 'Node.js download does not match its checksum from nodejs.org' }
  Expand-Archive $zip -DestinationPath $dir -Force
  Remove-Item $zip -Force
  $node = Join-Path $dir "$name\node.exe"
}

# 2. The wallet: the newest release signed by the xchain release key, from whichever mirror answers
$check = Join-Path $dir 'verify-release.cjs'
[IO.File]::WriteAllText($check, @'
// xchain · check a console wallet release without trusting the place it came from.
//   node verify-release.cjs <xchain-cli.json> [xchain.mjs]   → prints {"ok":true,"build":…,"pq":true|false} or {"ok":false,"why":…}
// The manifest must be signed by today's xchain release key (hybrid Ed25519 + ML-DSA-87): the first key pinned below,
// or the one its key handovers lead to (pinned below, and carried in the manifest's chain; each handover is signed by
// the old key and the new key, see src/release.mjs). The file must match its signed SHA-384 and size. Node.js without ML-DSA (older than 24) checks the Ed25519 half only and says so (pq:false).
// Any mirror can serve the files: a changed file or manifest fails here.
'use strict';
const { createHash, createPublicKey, verify } = require('crypto');
const fs = require('fs');
const PUB = '365d7f7473f011ce16aa470cf6be694dd47cc49df4d9766ebe6e855a475f9c2ce20e747cff54d3a7bdf4c5e45f58b50b33280b9ad65d829178edde0de58c9dc5479df71a822d01353731e349c6f1e4838b33d3e8da94b733235f3be12e8be4ee87968f5a0592ff23d2fdd1939f8fd2386ab4db6f44ee8c83229fdeb9705f0ea96da2b599f5a61b8e1a72710a9723046dfeba8db705c0cd28fb01f15504af607f218341766c2e2693c3faf6e86a2e7170a161815d1ac92063e895835143fc26b00d90b85f7c4726489eb30f1ad29be1958d16e2b8019fba1010dd5bdd436298e3b9885fb57ccca5afb126cc487801c9e232cb6baf0cae58c5c9683ec2cc6c579a5c619f06b47dd69a7f892c052708379c9b41c4a7cbe9e051c1335ef95d7241d96b6171b5d8596dc3b69833b6752d2c7178d0dd4b3b286db191b832c31f1bcfd691a0da9d2319a6237779c293fd346831eedfa0afa077fec082b913aa9c4dd0678d7a20f5c460651daf85e20413aace0315ceca4267d6dd3022cb1db9e8e40e1a285fe72471d207b2db7252dc8479a09f10475c1483c5496e35af0ee35c1397ad3e360c061132c21e9dc4cfdd71fcbe63be0133c58d6de68e8f2c899c16fc920cef3125d5e7f689461140da97eed9ade23f17d87dc9bb4277c46ecc8d0b9cb3014c8a5c7030e2b3f6a5faa6a216200bcbf88d816a7094c336cf6455166c7644b2463b0f34e4e514d7546e248ab725713052c02d457d57cce843857d225967368ea2536c5322112e911a327d832e84623e81b9ff0f35aba8a6f0077b8b5b9cfdf3da9b29af0e8a0df0a62ff8d82f6f709d40cb793f9ef2049c516149e0ec6b04506c17fed7577781464de4bb5e9814c92b5f801b7598818cf57219e0a1be20a7a226d9f89251e44f976ef9452402f11ee20ae9464085dcd2228984d500cc020494a7efb1d9ccffa6ab600f12c636c9df24addfd808b49abcfde9c4375806ce5cf2a30fe455bde61d5ed3e0f095288e7ef5d3bf8f454ebab269d36d31462014c18bd6b97d782e907c8bd86e6c38ca1ee66d9f7f8f68daa8ae79b17806e6d7c6e368e81917d75fae11287853426cbc3ec0763769d4218a0a3a75edafafeb113155e86dcf31d48488dbf882ec0c9b3221e2fd946983d1a0a44a653a000cbf7ed5b0986a46b12087163bac3395803aef85ad8780f4691aa295deba5588e7ab6325a4a018b429b47f7d94b4ae1022d9f6a0150b8cb4b3f46746acd96196c36c751a3e2dc54f141ccc1ab322b63f62b6817de46900700d6046475b4b9116205012a5c86b6390be677f999d9e746d10e9d71cd1b56831046524484b9161a8d2d93263d8c4ad0d23394c7603e5e0fecb98e71b23532cc70320607f846f7c1258aa8a9a1337f4495d18a2a54e55ce667ac33677662d0aa2b75153af868db60e7a5984df509d71b11e4d2a2963818ff90a98edebb05b69760410b678dd6f3212f4623010bf8b05d0d1050d20be76737d30bccdf16d0a186381a9f4a1b4537fc1d34a60683a71e9811d6077ba373963e3c70e7918d67617be67aafd57544a9abfc3f8256eb2e3fd60218593303ea936a12f3e1a9096ecb33cb1d1ffdf225fce22d6f3952fe5a31fd38b631e4c8aa59435661970405079bb922cba3d4c9cb979a24eced5bae2ee19aba7f36b21099df8786a324a4853385230efb46183abdf85f982cad05866380c045bfe0a5af7e6616ccc9da447934c5f39fe89771b5023ce36d7c552fa6199ee260a473b35a2837c10e4e7d1244b4acd379cf27b1feb307fe30bea949fbba0ffa80098f3ca5e510d1fc633e510078a60fed98edfaa5eecc3b66ab14040b73e40b76147afe952f0990ae7cba4e2f9cc395dc68b7734fd5f95ad5d6d5f451954f2b28652b706ffca42f21ba41df0614675d311e90f87bc39b8aa4a259f93955d9817a61fe89519c28d70e007b36011920ee2d8393611a0816d569f4c5cee8ec8bbc89beb847ac45e575be297b2a5bc3caa10ce0cd4ee6ce2bac260ad0a67d8f1cddab418fb3bcc51a18b6747ad9fa5d4d0a7dd50725505bd22e3207affcf3533cbb1b647dd81638bbc2bf710761b58b6a1d02f328110e50c1ee0f29164e1ed1f92a798601c3cba0db16f83038127a6d456de2ad7e277bdfc8138ea20e634271d10ae411c412d16897dcf3744bbaa0fed5dfd61fdb5abe9ba40cb35a4ed34fdf7769834af178bf36a15da5dd4e3f176e138ad896179c4346f0ba7232d048cd890173af0d3ea0664b81a98fe62a3c64647b06621a1bbac3b05ee8863ea7d3b3efa8133a917bca6aa1edb32de8f479fd223efea7fc951160cd3def82d50120ce6e4b9acfe50cbce35ca8cf3966691b8e54464af1e3269abc6f632236317257bf4c0c869ebfad8d04f667f448ea3b04634f5fb197a7346f17c78ec2a4d0cc1c5e81e47070979ccb4a5607bcc5706d8a3e94b073b21a559804ddd3ad72412275eecd11066acd9d34b4eb01bc384e883f1b893b40c28654fae5c34d40c284c1b411be1e234902844798aa03364d587548edc034a5f84407f32f27a6fe8397f47ff8e83c4e0e05825e6ef0f4780137bde36b96a578c73527168d651fa127f2ee2016f7feb68c02860076561670b4a2049aa61ceff2f3f1d173fe36123e13e508e2640f5d8fba643fe86a6df8001543dc89af5684666b96b77a614d753c472cc7750e7e2143bdf6c1ac140b28b773ae5be9480be45cdade42de58fe95aa5886b4010ac7df79ded7b79397ce799b63a67d36abc320cf5ee639a406e2fcaae1d88fd5aec824840f0ec30c4dbcc21edbaa97e922897422a729bb6cfa43988fbb48a2edd8481bdbd8c48ba3dd3f75ea8f4c8d2b807f53a07aa18e8b9adf7b830625597efd82a00c8c49a7d21818bd70bc8d283c9305ba75f39204671e2b7971671bd15366de8ddeef593b1939775cd87b04cf59659b44a752b7b923819a486b372d2530bbc2c02df3f0891377f1408f708973603ce35ea652cc29f506ee9675e484bde36e34eeaec6607e91262df204ffefd6756b87cc30f328d317f14e0c879108f6b60a88974b16f6891e3a5def7afd74f8ecf2cfb9ec723896acb7f866b6bf7022c74e2b9a615dcba924e8be656e064b6ca150bdb1cb60b696302783e320b4330fb6894bfa2a65774451d523d497bfb2a90c1647f6c59086a2f559eb2f4a0e67ce084c787429b9d0db8cb03d671836e88576b80e9863efeea8fff24972f03b471087744ffefd34023c4c4c28d37a4072da999f8d4075a4f7a212b5c663ac4a4002cdbec81d2f89df63aaf2e89a2db432b82d960f7a8a228294a530f705299f99795e52b403378ff3d39d5238c8e19772db6ca4b352613ad30a0d71d8fbe6e29b35ffaa36d5c6c5b518324940ca3a5572b881763aaf2e2a5f7cf7cab4705384bf22d44b008b77e66e7151722ec62764afc1a38473947262d4f6a340386d0181fa98ddb7f9ee15a968732d700792883a7080f5c99b6979df2c28af6e934388a571d8b257ff6c4a05ca833be428f40b5b64a6302ba72e581585a661dd07d559492381df2c24b7188f7e32894d489c1379a2ce72652809f291ea06f3323d28afa6c25050e395652b0b7a11aaa935b87b685562c32f6eb85c38eea563b207c7f58fe60dae6b503818e10964a12647f5005a3fbde33790222a8a07ec3f02ad6d9bf7c53ec43490a';
// The key handovers known when this file was made (tools/make-installers.mjs writes them from src/release-pub.json).
const HANDOVERS = [];
const PUB_HEX = 2 * (32 + 2592);
const SIG_HEX = 2 * (64 + 4627);
const ED_SPKI = Buffer.from('302a300506032b6570032100', 'hex');
const ML_SPKI = Buffer.from('30820a32300b060960864801650304031303820a2100', 'hex');
const canon = (v) => (Array.isArray(v) ? '[' + v.map(canon).join(',') + ']' : v && typeof v === 'object' ? '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canon(v[k])).join(',') + '}' : JSON.stringify(v));
const out = (o) => { process.stdout.write(JSON.stringify(o) + '\n'); process.exit(o.ok ? 0 : 1); };
const hex = (s, n) => typeof s === 'string' && s.length === n && /^[0-9a-f]+$/.test(s);
// → { ed, pq }: pq null when this Node.js has no ML-DSA
function sig(pub, z, u) {
  if (!hex(pub, PUB_HEX) || !hex(u, SIG_HEX)) return { ed: false, pq: false };
  let ed = false, pq = null;
  try { ed = verify(null, z, createPublicKey({ key: Buffer.concat([ED_SPKI, Buffer.from(pub.slice(0, 64), 'hex')]), format: 'der', type: 'spki' }), Buffer.from(u.slice(0, 128), 'hex')); } catch { ed = false; }
  try { pq = verify(null, z, createPublicKey({ key: Buffer.concat([ML_SPKI, Buffer.from(pub.slice(64), 'hex')]), format: 'der', type: 'spki' }), Buffer.from(u.slice(128), 'hex')); } catch { pq = null; }
  return { ed, pq };
}
let pqAll = true;
const good = (s) => { if (s.pq === null) pqAll = false; return s.ed && s.pq !== false; };
// Follow the handovers from the first key (same rules as src/release.mjs currentKey).
function todayKey(list) {
  const next = new Map();
  for (const h of list.slice(0, 64)) {
    if (!h || h.kind !== 'xchain/key-handover' || h.v !== 1 || !hex(h.from, PUB_HEX) || !hex(h.to, PUB_HEX) || h.from === h.to || !Number.isSafeInteger(h.at) || h.at < 1) continue;
    if (Object.keys(h).filter((k) => k !== 'u' && k !== 'w').sort().join(',') !== 'at,from,kind,to,v') continue;
    const hz = Buffer.from(createHash('sha384').update('xchain/key-handover/v1|' + canon({ kind: h.kind, v: h.v, from: h.from, to: h.to, at: h.at })).digest('hex'), 'hex');
    if (!good(sig(h.from, hz, h.u)) || !good(sig(h.to, hz, h.w))) continue;
    if (next.has(h.from) && next.get(h.from) !== h.to) out({ ok: false, why: 'two different handovers from one release key: it may be stolen, so no release is accepted' });
    next.set(h.from, h.to);
  }
  let pub = PUB;
  const seen = new Set([pub]);
  for (let i = 0; i < 16 && next.has(pub); i++) { pub = next.get(pub); if (seen.has(pub)) out({ ok: false, why: 'the key handovers go round in a circle' }); seen.add(pub); }
  return pub;
}
let m;
try { m = JSON.parse(fs.readFileSync(process.argv[2], 'utf8')); } catch { out({ ok: false, why: 'no manifest' }); }
if (!m || m.kind !== 'xchain/cli-release' || m.v !== 1 || !Number.isSafeInteger(m.build) || !Number.isSafeInteger(m.size) || !/^[0-9a-f]{96}$/.test(m.sha384 || '') || typeof m.u !== 'string' || m.u.length !== SIG_HEX || (m.chain !== undefined && (!Array.isArray(m.chain) || m.chain.length > 16))) out({ ok: false, why: 'not a console wallet release manifest' });
const body = { kind: m.kind, v: m.v, build: m.build, sha384: m.sha384, size: m.size, published: m.published, notes: m.notes };
const z = Buffer.from(createHash('sha384').update('xchain/release/v1|' + canon(body)).digest('hex'), 'hex');
const s = sig(todayKey([...HANDOVERS, ...(m.chain || [])]), z, m.u);
if (!s.ed) out({ ok: false, why: 'the release signature is not valid' });
if (s.pq === false) out({ ok: false, why: 'the post-quantum release signature is not valid' });
if (s.pq === null) pqAll = false;
if (process.argv[3]) {
  let f;
  try { f = fs.readFileSync(process.argv[3]); } catch { out({ ok: false, why: 'no wallet file' }); }
  if (f.length !== m.size || createHash('sha384').update(f).digest('hex') !== m.sha384) out({ ok: false, why: 'the wallet file does not match its signed checksum' });
}
out({ ok: true, build: m.build, pq: pqAll });
'@)
Say 'looking for the newest signed wallet...'
$best = $null
$try = Join-Path $dir 'xchain-cli.json.try'
$keep = Join-Path $dir 'xchain-cli.json.best'
foreach ($b in $mirrors) {
  try { Invoke-WebRequest "$b/xchain-cli.json" -OutFile $try -UseBasicParsing -TimeoutSec 20 } catch { Say "$b : no answer"; continue }
  $r = (& $node $check $try | ConvertFrom-Json)
  if (-not $r.ok) { Say "$b : $($r.why)"; continue }
  if (-not $best -or $r.build -gt $best.build) { $best = @{ build = $r.build; base = $b; pq = $r.pq }; Copy-Item $try $keep -Force }
}
Remove-Item $try -Force -ErrorAction SilentlyContinue
if (-not $best) { throw 'no mirror gave a signed wallet release. Try again later, or add a node: $env:XCHAIN_MIRRORS="https://<node>/wallet"' }
$app = Join-Path $dir 'xchain.mjs'
$tmp = "$app.new"
$got = $false
foreach ($b in @($best.base) + ($mirrors | Where-Object { $_ -ne $best.base })) {
  try { Invoke-WebRequest "$b/xchain.mjs" -OutFile $tmp -UseBasicParsing -TimeoutSec 60 } catch { continue }
  $r = (& $node $check $keep $tmp | ConvertFrom-Json)
  if ($r.ok) { $got = $b; break }
  Say "$b : $($r.why)"
}
if (-not $got) { Remove-Item $tmp -Force -ErrorAction SilentlyContinue; throw 'no mirror gave the wallet file that matches the signed release' }
Move-Item $tmp $app -Force
Move-Item $keep (Join-Path $dir 'xchain-cli.json') -Force
if (-not $best.pq) { Say 'note: this Node.js checks the Ed25519 half of the signature only; the wallet checks both itself' }

# 3. 'xchain' for next time (user PATH, no admin)
Set-Content -Encoding ascii (Join-Path $dir 'xchain.cmd') "@echo off`r`n`"$node`" `"%~dp0xchain.mjs`" %*"
$path = [Environment]::GetEnvironmentVariable('Path', 'User')
if (-not (($path -split ';') -contains $dir)) { [Environment]::SetEnvironmentVariable('Path', (($path, $dir) -join ';').Trim(';'), 'User'); $env:Path += ";$dir" }
Say "ready (build $($best.build), signed, from $got). Next time just type: xchain"

# 4. Start
& $node $app @args
