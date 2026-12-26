#!/usr/bin/env bash
# Opens VYREX City for the open house (docs/OPEN-HOUSE.md). The show runs by itself all day.
#
#   scripts/open-house.sh            full screen with sound, when Chrome, Edge, Brave or Chromium is there
#   scripts/open-house.sh --urdu     the texts in Urdu
#   scripts/open-house.sh --both     one round in English, the next in Urdu, in turn
#   scripts/open-house.sh --hands    two visitors decide with the keys A and L; can be used with --urdu or --both
#   scripts/open-house.sh --touch    the version with stories and a game that visitors play
#   scripts/open-house.sh --tour     the older realistic city, with camera flights
#   scripts/open-house.sh --day      the oldest show, one day with seven attacks
#   scripts/open-house.sh --window   in the normal browser window
#
# It uses the running console when that answers, otherwise the plain files. BROWSER_BIN sets the browser.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
page="" query="" window=0
add() { if [ -z "$query" ]; then query="?$1"; else query="$query&$1"; fi; }
for a in "$@"; do case "$a" in
  --urdu) add lang=ur ;; --both) add lang=both ;; --hands) add hands ;; --touch) page="play.html" ;; --tour) query="?tour" ;; --day) query="?day" ;; --window) window=1 ;;
  *) echo "Unknown option: $a"; sed -n '4,11p' "$0" | sed 's/^# *//'; exit 2 ;;
esac; done
base="${CONSOLE_URL:-http://localhost:3001}/city/"
if curl -fsS -o /dev/null -m 3 "$base" 2>/dev/null; then
  url="$base$page$query"; echo "Opening the show from the running console: $url"
else
  url="file://$(printf '%s' "$here" | sed 's/%/%25/g; s/ /%20/g; s/#/%23/g; s/?/%3F/g')/web/console/city/${page:-index.html}$query"
  echo "The console is not running. Opening the plain files; the live view is not available."
fi

# an almost empty battery puts a computer to sleep, whatever keeps it awake
if command -v pmset >/dev/null && pmset -g batt 2>/dev/null | grep -q "Battery Power"; then
  echo "NOT CHARGING: this Mac runs on its battery. Plug in the charger, or the show stops when it is empty."
elif grep -qs Discharging /sys/class/power_supply/BAT*/status; then
  echo "NOT CHARGING: this computer runs on its battery. Plug in the charger, or the show stops when it is empty."
fi

# awake CMD...: runs a command and keeps the screen on for as long as it runs
awake() {
  if command -v caffeinate >/dev/null; then caffeinate -d -i "$@"
  elif command -v systemd-inhibit >/dev/null; then systemd-inhibit --what=idle:sleep --why="VYREX City" "$@"
  else "$@"; fi
}

browser="${BROWSER_BIN:-}"
if [ -z "$browser" ] && [ "$window" = 0 ]; then
  for b in "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge" \
           "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser" "/Applications/Chromium.app/Contents/MacOS/Chromium" \
           google-chrome google-chrome-stable microsoft-edge chromium chromium-browser brave-browser; do
    if command -v "$b" >/dev/null 2>&1; then browser="$b"; break; fi
  done
fi
if [ -n "$browser" ] && [ "$window" = 0 ]; then
  # A profile of its own, so that the sound setting counts even when the browser is already open.
  profile="${TMPDIR:-/tmp}/vyrex-city-browser"
  echo "Full screen with sound. To stop: Cmd+Q on a Mac, Alt+F4 elsewhere, or Ctrl+C here."
  while true; do
    code=0
    awake "$browser" --kiosk --autoplay-policy=no-user-gesture-required --user-data-dir="$profile" --no-first-run \
      --no-default-browser-check --disable-background-networking --disable-component-update --disable-session-crashed-bubble \
      --hide-crash-restore-bubble --disable-pinch --overscroll-history-navigation=0 "$url" >/dev/null 2>&1 || code=$?
    # 0: somebody closed it. 130 and 143: stopped from here. Anything else was a crash, so it opens again.
    case "$code" in 0|130|143) exit 0 ;; esac
    echo "The browser stopped (code $code). Opening it again in 3 seconds."; sleep 3
  done
fi

if command -v open >/dev/null; then open "$url" || open "${url%%\?*}"   # some systems refuse a file address with options
elif command -v xdg-open >/dev/null; then xdg-open "$url" >/dev/null 2>&1 &
else echo "Open this address in a browser: $url"; exit 0; fi
echo "Press F in the browser for full screen. The first key also starts the sound."
if [ -t 1 ] && command -v caffeinate >/dev/null; then
  echo "This Mac stays awake until you press Ctrl+C here."
  exec caffeinate -d -i
fi
