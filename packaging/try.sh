#!/usr/bin/env bash
# Try an installed WebProbe: the command-line program and the desktop app each
# pass a request on, and the app draws its window.
#
# Usage: try.sh DIR [--no-window]     DIR holds the programs
#        WINDOW_PNG=FILE              where to keep the picture of the window
set -euo pipefail

dir=$1
window=${2:-}
exe=""
[ -e "$dir/webprobe.exe" ] && exe=.exe
python=$(command -v python3 || command -v python)
work=$(mktemp -d)
pids=()
cleanup() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
}
trap cleanup EXIT

mkdir "$work/www"
echo "hello from the origin" > "$work/www/index.html"
(cd "$work/www" && exec "$python" -m http.server 18099 --bind 127.0.0.1 >/dev/null 2>&1) &
pids+=($!)

passes_on() { # the proxy on port $1, of process $2
  for _ in $(seq 60); do
    if curl -sS -x "http://127.0.0.1:$1" http://127.0.0.1:18099/ 2>/dev/null | grep -q "hello from the origin"; then
      return 0
    fi
    kill -0 "$2" 2>/dev/null || break
    sleep 1
  done
  echo "no answer through port $1" >&2
  return 1
}

"$dir/webprobe-headless$exe" --version
"$dir/webprobe-headless$exe" proxy --port 18181 --seconds 90 &
pids+=($!)
passes_on 18181 $!
echo "webprobe-headless: ok"

"$dir/webprobe$exe" --version
if [ "$window" = --no-window ]; then exit 0; fi

export WEBPROBE_NO_START_SCREEN=1
WEBPROBE_PORT=18182 "$dir/webprobe$exe" --temporary-project &
app=$!
pids+=("$app")
passes_on 18182 "$app"
kill "$app"
wait "$app" || true
echo "webprobe: ok"

picture=${WINDOW_PNG:-$work/window.png}
WEBPROBE_PORT=18183 "$dir/webprobe$exe" --temporary-project --screenshot "$picture"
[ "$(wc -c < "$picture")" -gt 20000 ] || { echo "the window is empty" >&2; exit 1; }
echo "window: ok"
