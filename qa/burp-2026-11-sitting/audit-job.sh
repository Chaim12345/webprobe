#!/usr/bin/env bash
# One audit-only job of raw requests, run by the SitAudit extension in its own
# Burp. usage: audit-job.sh JOB [LABEL]   (JOB: see make_jobs.py)
# For the 2026.7.3 half of RV-8: BURP_JAR=/opt/BurpSuite/burpsuite.jar audit-job.sh rv8 old
# For RV-11: REQUESTS=DIR audit-job.sh dvwa   (DIR/*.req, CRLF, Host: 127.0.0.1:PORT)
set -euo pipefail
. "$(dirname "$0")/env.sh"
job=${1:?usage: audit-job.sh JOB [LABEL]}
name=$job${2:+-$2}
if [ -f "$RV_ROOT/runs/$name/DONE" ] && [ "${FORCE:-0}" != 1 ]; then echo "already done: $RV_ROOT/runs/$name"; exit 0; fi
d=$(run_dir "$name")

jar_out=$RV_ROOT/build/sitaudit.jar
if [ ! -f "$jar_out" ] || [ "$HERE/SitAudit.java" -nt "$jar_out" ]; then
  rm -rf "$RV_ROOT/build"; mkdir -p "$RV_ROOT/build/classes"
  javac --release 17 -cp "$API_JAR" -d "$RV_ROOT/build/classes" "$HERE/SitAudit.java"
  jar --create --file "$jar_out" -C "$RV_ROOT/build/classes" .
fi

trap cleanup EXIT
case ${REQUESTS:+own}$job in
  own*) ;;   # your requests, your target: it must already run on 127.0.0.1
  rv24)
    need_free $PORT_RELAY $PORT_TARGET
    spawn target "$d/target.log" "$TARGET_BIN" -addr 127.0.0.1:$PORT_TARGET
    wait_port $PORT_TARGET 60
    spawn relay "$d/relay.log" python3 -I "$REPO/qa/baseline-2026-12-12/log_relay.py" $PORT_RELAY $PORT_TARGET "$d/counts.json"
    wait_port $PORT_RELAY 30 ;;
  rv15-burpsy)
    need_free $PORT_TARGET
    spawn target "$d/target.log" "$TARGET_BIN" -addr 127.0.0.1:$PORT_TARGET
    wait_port $PORT_TARGET 60; sleep 2 ;;
  rv15-*)
    need_free $(seq $PORT_PAIR $((PORT_PAIR + 5)))
    spawn server "$d/server.out" python3 -I "$HERE/pair.py" $PORT_PAIR "$d/requests.jsonl"
    wait_port $PORT_PAIR 30 ;;
  *)
    need_free $PORT_LOG
    spawn server "$d/server.out" python3 -I "$HERE/fixtures.py" $PORT_LOG "$d/requests.jsonl"
    wait_port $PORT_LOG 30 ;;
esac
if [ -n "${REQUESTS:-}" ]; then
  mkdir -p "$d/requests"; cp "$REQUESTS"/*.req "$d/requests/"
else
  python3 -I "$HERE/make_jobs.py" "$job" "$d/requests" "$d/target.log"
fi

user_config "$d/user.json" "$jar_out"
project_config "$d/project.json"
sha256sum "$BURP_JAR" >"$d/inputs.sha256"
date -Is >"$d/start.txt"
start_burp "$d" "$BURP_JAR" -Dsit.job="$d/requests" -Dsit.out="$d/audit.json"
for ((i = 0; i < 3 * 3600; i += 10)); do
  [ -f "$d/audit.json" ] && break
  alive burp || die "Burp stopped before the audit finished (see $d/burp.log)"
  [ $i != 600 ] || [ -n "${REQUESTS:-}" ] || [ $job = rv15-burpsy ] || [ -s "$d/requests.jsonl" ] || [ -s "$d/counts.json" ] || echo "warning: nothing received after 10 minutes; is the extension loaded?"
  sleep 10
done
[ -f "$d/audit.json" ] || die "no result after 3 hours"
date -Is >"$d/end.txt"
sleep 8
[ ! -f "$d/counts.json.lines" ] || mv "$d/counts.json.lines" "$d/heads.log"
if grep -q '"error"' <(head -c 10 "$d/audit.json"); then cat "$d/audit.json"; die "the extension failed"; fi
touch "$d/DONE"
echo "job finished: $d"
