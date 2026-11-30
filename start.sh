#!/bin/sh
# Joins the network on the first start (fetches the public network file, makes this machine's validator key),
# then runs the node. Later starts continue from data/.
#
# Automatic updates: the node installs signed releases itself and exits so this script starts it on the new code.
# If a freshly installed build fails to start three times in a row, this script puts the previous code back and
# marks that build as bad, so it is not installed again. XCHAIN_AUTO_UPDATE=0 turns updates off.
set -e
APP="$(cd "$(dirname "$0")" && pwd)"
cd "$APP"
DATA="${XCHAIN_DATA:-$APP/data}"
UP="$DATA/update"

if [ -f "$UP/pending.json" ]; then
  n=$(cat "$UP/boots" 2>/dev/null || echo 0)
  n=$((n + 1))
  echo "$n" > "$UP/boots"
  if [ "$n" -gt 3 ] && [ -d "$UP/previous" ]; then
    build=$(node -e "try{console.log(JSON.parse(require('fs').readFileSync(process.argv[1],'utf8')).build)}catch{console.log('unknown')}" "$UP/pending.json" 2>/dev/null || echo unknown)
    echo "[start] build $build failed to start 3 times: rolling back to the previous code"
    cp -R "$UP/previous/." "$APP/"
    touch "$UP/bad-$build"
    rm -f "$UP/pending.json" "$UP/boots"
  fi
fi

if [ ! -f "$DATA/net.json" ]; then
  node cli.mjs join "${XCHAIN_JOIN:-https://xchaincorex.com/api/node}"
fi
: "${XCHAIN_PEERS:=seed.xchaincorex.com:44645}"
export XCHAIN_PEERS
exec node node.mjs 1
