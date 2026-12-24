#!/usr/bin/env bash
# The reference run: Burp's default crawl-and-audit of the 586 BurpSy GET
# seeds, through the logging relay. Same route as 2026-12-07 (REST API).
# Running it again while Burp is still up resumes polling the same task.
set -euo pipefail
. "$(dirname "$0")/env.sh"
d=$RV_ROOT/runs/reference
if [ -f "$d/DONE" ] && [ "${FORCE:-0}" != 1 ]; then echo "already done: $d"; exit 0; fi

if [ -f "$d/task" ] && alive burp && alive target && alive relay && [ "${FORCE:-0}" != 1 ]; then
  echo "resuming task $(cat "$d/task")"
else
  ! alive burp || die "a Burp of this sitting is still running; wait for it or run stop.sh"
  stop_one relay; stop_one target
  d=$(run_dir reference)
  need_free $PORT_RELAY $PORT_TARGET $PORT_API
  sha256sum "$TARGET_BIN" "$BURP_JAR" >"$d/inputs.sha256"
  spawn target "$d/target.log" "$TARGET_BIN" -addr 127.0.0.1:$PORT_TARGET
  wait_port $PORT_TARGET 60
  sleep 2
  (cd "$d" && python3 -I "$REPO/qa/baseline-2026-12-07/make_manifest.py" target.log http://127.0.0.1:$PORT_RELAY)
  chmod 600 "$d/manifest.json" "$d/urls.json" "$d/urls.txt" "$d/target.log"
  spawn relay "$d/relay.log" python3 -I "$REPO/qa/baseline-2026-12-12/log_relay.py" $PORT_RELAY $PORT_TARGET "$d/counts.json"
  wait_port $PORT_RELAY 30
  user_config "$d/user.json"
  project_config "$d/project.json"
  start_burp "$d" "$BURP_JAR"
  wait_port $PORT_API 120
  date -Is >"$d/start.txt"
  python3 -I "$HERE/rest.py" submit $PORT_API "$d/urls.json" >"$d/task"
fi

python3 -I "$HERE/rest.py" poll $PORT_API "$(cat "$d/task")" "$d/burp-issues.json" "$RV_ROOT/pids/burp"
date -Is >"$d/end.txt"
sleep 8   # the relay writes its counts every 5 s
stop_one burp; stop_one relay; stop_one target
mv "$d/counts.json.lines" "$d/heads.log"
touch "$d/DONE"
echo "reference run finished: $d"
