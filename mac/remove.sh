#!/bin/bash
# Removes everything that setup.sh added to this Mac, then shows that it is gone.
set -uo pipefail

main() {
  local dir=$HOME/.telegraph-scorer label=com.telegraph-scorer left=0
  local plist=$HOME/Library/LaunchAgents/$label.plist
  if [[ -e $dir && ! -f $dir/.made-by-setup ]]; then
    echo "Stopped: $dir was not made by setup.sh, so nothing was removed." >&2
    exit 1
  fi
  local made_folder=0
  [[ -f $dir/.made-launchagents ]] && made_folder=1

  launchctl bootout "gui/$UID/$label" 2>/dev/null
  for _ in {1..20}; do
    pgrep -qf "^$dir/scorer" || break
    sleep 1
  done
  rm -f "$plist"
  rm -rf "$dir"
  if ((made_folder)); then rmdir "$HOME/Library/LaunchAgents" 2>/dev/null; fi

  gone "Files, model and key" test ! -e "$dir"
  gone "Start-up item" test ! -e "$plist"
  gone "Background job" not launchctl print "gui/$UID/$label"
  gone "Running program" not pgrep -f "$dir/scorer"
  if ((left)); then
    echo "Something is left. Restart the Mac and run this again."
    exit 1
  fi
  printf '\nThe Mac is clean. No system settings were changed by the setup.\n'
  echo "Last step: in Cloudflare, open telegraph-scorer > Settings and delete the Worker."
}

# shellcheck disable=SC2329
not() { ! "$@" >/dev/null 2>&1; }
gone() {
  local name=$1
  shift
  if "$@"; then echo "Gone: $name"; else
    echo "STILL THERE: $name"
    left=1
  fi
}

main "$@"
exit
