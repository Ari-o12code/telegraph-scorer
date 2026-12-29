#!/bin/bash
# Sets up the scorer on an Apple Silicon Mac. No admin rights are used.
# Everything goes in ~/.telegraph-scorer, plus one file in ~/Library/LaunchAgents
# that keeps the scorer running. Running it again continues where it stopped.
# Remove it all with: bash ~/.telegraph-scorer/remove.sh
set -euo pipefail

main() {
  local address=${SCORER_URL:-https://telegraph-scorer.plain-checks.workers.dev}
  local archive=${SCORER_ARCHIVE:-https://raw.githubusercontent.com/Ari-o12code/telegraph-scorer/eac6a5733bb1b963143ddda09cecbd63c3348321/scorer-mac.tar.gz}
  local archive_sha=${SCORER_ARCHIVE_SHA:-7e067d66338d384993fe3f65aa0af2a40ff54cabfd7589d6955b1d8097e7f896}
  local model=https://github.com/telegraphprotocol/telegraph-foundation/releases/download/minicheck-deberta-v3-large-512-with-ref-v1-with-training-base
  local dir=$HOME/.telegraph-scorer label=com.telegraph-scorer
  local plist=$HOME/Library/LaunchAgents/$label.plist

  [[ $(uname -s) == Darwin && $(sysctl -n hw.optional.arm64 2>/dev/null) == 1 ]] || stop "This needs a Mac with Apple Silicon."
  [[ $EUID -ne 0 ]] || stop "Run this without sudo."
  if [[ -e $dir && ! -f $dir/.made-by-setup ]]; then stop "$dir already exists and was not made by this script."; fi
  if [[ -e $plist && ! -f $dir/.made-by-setup ]]; then stop "$plist already exists and was not made by this script."; fi
  if [[ ! -f $dir/foundation/foundation.onnx.data ]] && (($(df -Pk "$HOME" | awk 'NR==2 {print $4}') < 6 * 1024 * 1024)); then
    stop "This needs 6 GB of free space."
  fi

  umask 077
  mkdir -p "$dir/foundation"
  chmod 700 "$dir"
  touch "$dir/.made-by-setup"
  # Which folders were missing, so that removal leaves the others alone.
  if [[ ! -d $HOME/Library/LaunchAgents ]]; then touch "$dir/.made-launchagents"; fi

  step "1/5 Downloading the scorer"
  get "$archive" "$dir/scorer-mac.tar.gz" "$archive_sha"
  tar -xzf "$dir/scorer-mac.tar.gz" -C "$dir"

  step "2/5 Downloading Telegraph's model (1.8 GB, continues if it is interrupted)"
  local sha name
  while read -r sha name; do get "$model/$name" "$dir/foundation/$name" "$sha"; done <"$dir/foundation.sha256"

  step "3/5 Scoring 30 test texts on this Mac (about 2 minutes)"
  launchctl bootout "gui/$UID/$label" 2>/dev/null || true
  "$dir/scorer" -check -package "$dir/VULNERABILITY_TRIAGE.safetensors" -foundation "$dir/foundation"

  step "4/5 Connecting to $address"
  if [[ ! -s $dir/key ]]; then openssl rand -hex 32 >"$dir/key"; fi
  local code
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 20 "$address/health" || true)
  [[ $code == 200 ]] || stop "$address does not answer yet (it said $code). Import the project in Cloudflare first, then run this again."
  if ! accepted; then
    pbcopy <"$dir/key"
    printf '\nIn Cloudflare, open telegraph-scorer > Settings > Variables and Secrets > Add.\n'
    printf 'Type: Secret. Name: KEY. Value: paste it, it is already copied. Then press Deploy.\n\n'
    printf 'Waiting for Cloudflare. If you copied something else since, run: pbcopy < ~/.telegraph-scorer/key\n'
    until accepted; do sleep 5; done
    if [[ $(pbpaste) == "$(cat "$dir/key")" ]]; then pbcopy </dev/null; fi
  fi
  echo "Cloudflare accepted the key."

  mkdir -p "$HOME/Library/LaunchAgents"
  sed -e "s|@DIR@|$dir|g" -e "s|@ADDRESS@|$address|g" "$dir/$label.plist" >"$plist"
  launchctl bootstrap "gui/$UID" "$plist"
  printf 'Starting the scorer'
  local tries=0
  until [[ $(curl -s --max-time 10 "$address/health") == *'"ok":true'* ]]; do
    if ((++tries > 60)); then
      echo
      tail -5 "$dir/scorer.log" >&2
      stop "The scorer did not connect."
    fi
    printf .
    sleep 5
  done
  echo

  step "5/5 Scoring the same 30 texts through the public address"
  "$dir/scorer" -check -connect "$address" -package "$dir/VULNERABILITY_TRIAGE.safetensors"

  printf '\nThe scorer is running. Runnable address:\n%s/runnable\n\n' "$address"
  echo "Keep this Mac on, online and logged in until the scorer is judged. It stays awake by itself while the scorer runs."
  echo "To remove everything afterwards: bash ~/.telegraph-scorer/remove.sh"
}

step() { printf '\n== %s\n' "$1"; }
stop() {
  printf '\nStopped: %s\n' "$1" >&2
  exit 1
}

# True once the public address knows the key. 426 means the key is right and only
# the WebSocket part is missing. The key is passed on stdin, so it is not visible
# in the list of running programs.
accepted() {
  [[ $(printf 'header = "Authorization: Bearer %s"\n' "$(cat "$dir/key")" |
    curl -s -K - -o /dev/null -w '%{http_code}' --max-time 20 "$address/connect") == 426 ]]
}

# get URL FILE SHA256: downloads a file unless it is there, and checks it.
get() {
  if [[ -f $2 && $(shasum -a 256 "$2" | cut -d' ' -f1) == "$3" ]]; then return; fi
  if [[ -f $2.part && $(shasum -a 256 "$2.part" | cut -d' ' -f1) == "$3" ]]; then
    mv "$2.part" "$2"
    return
  fi
  curl -fL --proto '=https' --retry 5 --retry-delay 3 -C - --progress-bar -o "$2.part" "$1"
  if [[ $(shasum -a 256 "$2.part" | cut -d' ' -f1) != "$3" ]]; then
    rm -f "$2.part"
    stop "$(basename "$2") is not the expected file. Run this again."
  fi
  mv "$2.part" "$2"
}

main "$@"
