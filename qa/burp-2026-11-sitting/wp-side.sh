#!/usr/bin/env bash
# The WebProbe half of RV-17 and RV-18, on the same seeds through the same
# relay. usage: wp-side.sh /path/to/release/webprobe-headless
set -euo pipefail
. "$(dirname "$0")/env.sh"
bin=${1:?usage: wp-side.sh WEBPROBE_HEADLESS}
ref=$RV_ROOT/runs/reference
[ -f "$ref/urls.txt" ] || die "run ref-scan.sh first (its urls.txt is the seed list)"
d=$(run_dir webprobe)
need_free $PORT_RELAY $PORT_TARGET
trap cleanup EXIT
spawn target "$d/target.log" "$TARGET_BIN" -addr 127.0.0.1:$PORT_TARGET
wait_port $PORT_TARGET 60
spawn relay "$d/relay.log" python3 -I "$REPO/qa/baseline-2026-12-12/log_relay.py" $PORT_RELAY $PORT_TARGET "$d/counts.json"
wait_port $PORT_RELAY 30
git -C "$REPO" rev-parse HEAD >"$d/scripts-commit.txt"
sha256sum "$bin" >"$d/inputs.sha256"
mapfile -t urls <"$ref/urls.txt"
date -Is >"$d/start.txt"
"$bin" --data-dir "$d/data" scan "${urls[@]}" --crawl --check-stats "$d/check-stats.txt" \
  --report "$d/wp-report.xml" >"$d/wp-scan.log" 2>&1
date -Is >"$d/end.txt"
sleep 8
stop_one relay
mv "$d/counts.json.lines" "$d/heads.log"
touch "$d/DONE"
echo "WebProbe run finished: $d"
