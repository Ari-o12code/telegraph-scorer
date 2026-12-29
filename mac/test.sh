#!/bin/bash
# Runs setup.sh and remove.sh on a clean Mac against a local copy of the Worker.
# Usage: mac/test.sh path/to/scorer-mac.tar.gz (needs Node)
set -euo pipefail
cd "$(dirname "$0")/.."
archive=$1 port=8799 dir=$HOME/.telegraph-scorer
export SCORER_URL=http://127.0.0.1:$port SCORER_ARCHIVE_SHA
SCORER_ARCHIVE_SHA=$(shasum -a 256 "$archive" | cut -d' ' -f1)
work=$(mktemp -d)

worker() {
  if [[ -f $work/pid ]]; then
    kill "$(cat "$work/pid")"
    sleep 2
  fi
  (cd worker && exec "$work/node_modules/.bin/wrangler" dev --port $port --persist-to "$work/state" "$@") >"$work/worker.log" 2>&1 &
  echo $! >"$work/pid"
}
snapshot() {
  (cd "$HOME" && find . -path './.telegraph-scorer*' -print -o -path ./Library/LaunchAgents -print -o -path './Library/LaunchAgents/*' -print -o -path './Library/Caches/*' -iname '*wasm*' -print | sort)
  pmset -g custom
}
health() { curl -s --max-time 10 "$SCORER_URL/health"; }
wait_for() { # seconds, text
  for ((i = 0; i < $1; i += 2)); do
    if [[ $(health) == *"$2"* ]]; then return; fi
    sleep 2
  done
  echo "health never showed $2" >&2
  exit 1
}

npm install --silent --prefix "$work" wrangler@4.177.0
worker
wait_for 60 '"ok":false'
snapshot >"$work/before"

mkdir -p "$dir"
touch "$dir/.made-by-setup"
cp "$archive" "$dir/scorer-mac.tar.gz"
# Stands in for pasting the key into Cloudflare.
(
  until [[ -s $dir/key ]]; do sleep 1; done
  sleep 3
  worker --var "KEY:$(cat "$dir/key")"
) &
time bash mac/setup.sh

echo "== awake, and listening on nothing"
pid=$(pgrep -f "^$dir/scorer")
pmset -g assertions | grep -i caffeinate
if lsof -nP -a -p "$pid" -iTCP -sTCP:LISTEN; then exit 1; fi
ps -o rss=,command= -p "$pid"
stat -f '%Sp %N' "$dir" "$dir/key"

echo "== restarts after a crash"
kill -9 "$pid"
sleep 5
wait_for 240 '"ok":true'
[[ $(pgrep -f "^$dir/scorer") != "$pid" ]]

echo "== a second run changes nothing"
key=$(cat "$dir/key")
bash mac/setup.sh >/dev/null
[[ $(cat "$dir/key") == "$key" ]]

echo "== removal"
bash "$dir/remove.sh"
snapshot | diff "$work/before" -
if pmset -g assertions | grep -i caffeinate; then exit 1; fi
kill "$(cat "$work/pid")"
rm -rf "$work"
echo "All Mac checks passed."
