#!/usr/bin/env bash
# All chain tests, each on a fresh network (5 nodes, test timings), in its own data folder.
#   XCHAIN_DATA=/path/to/an/empty/folder bash tools/suites.sh [test …]
# Without arguments — the full set. Prints a summary for each test.
cd "$(dirname "$0")/.." || exit 1
: "${XCHAIN_DATA:?set XCHAIN_DATA — a separate folder (it gets erased)}"
export XCHAIN_DATA
TESTS=${*:-"stake-test slash-test undo-test nick-test guard-test gov-test rank-test audit-test spam-test orphan-test double-spend"}
for t in $TESTS; do
  node cli.mjs init > /dev/null 2>&1
  node cli.mjs net > "$XCHAIN_DATA/net.log" 2>&1 &
  NET=$!
  for i in $(seq 1 60); do curl -s -m 2 http://127.0.0.1:9101/status > /dev/null && break; sleep 1; done
  sleep 3
  start=$(date +%s)
  out=$(timeout 900 node cli.mjs "$t" 2>&1)
  code=$?
  printf '%s
' "$out" > "$XCHAIN_DATA/../$t.out" 2> /dev/null
  kill $NET 2> /dev/null; wait $NET 2> /dev/null
  # test network nodes (HTTP 9101-9105) — stop them if they outlived the parent
  powershell -NoProfile -Command "Get-NetTCPConnection -State Listen -LocalPort 9101,9102,9103,9104,9105 -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id \$_.OwningProcess -Force -ErrorAction SilentlyContinue }" > /dev/null 2>&1
  sleep 1
  pass=$(printf '%s\n' "$out" | grep -c '✓')
  failn=$(printf '%s\n' "$out" | grep -c '✗')
  echo "=== $t: code $code · ✓ $pass · ✗ $failn · $(( $(date +%s) - start )) s"
  printf '%s\n' "$out" | grep '✗' | head -5
  printf '%s\n' "$out" | tail -2
done
