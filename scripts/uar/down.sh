#!/usr/bin/env bash
# Stop the app started by up.sh. Xvfb and D-Bus stay up for reuse.
set -u
STATE=/tmp/uar
if [ -s "$STATE/app.pid" ]; then
  pid=$(cat "$STATE/app.pid")
  kill "$pid" 2>/dev/null
  for _ in $(seq 1 20); do kill -0 "$pid" 2>/dev/null || break; sleep 0.2; done
  kill -9 "$pid" 2>/dev/null
  rm -f "$STATE/app.pid" "$STATE/wid"
fi
if [ -s "$STATE/backend.pid" ]; then
  kill "$(cat "$STATE/backend.pid")" 2>/dev/null
  rm -f "$STATE/backend.pid"
fi
echo "down"
