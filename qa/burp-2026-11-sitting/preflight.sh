#!/usr/bin/env bash
# Checks that the sitting can run here. Starts nothing.
set -u
. "$(dirname "$0")/env.sh"
bad=0
note() { echo "FAIL: $*"; bad=1; }
for f in "$JAVA" "$BURP_JAR" "$BURP_OLD_JAR" "$API_JAR" "$TARGET_BIN" "$PREFS"; do [ -f "$f" ] || note "missing $f"; done
for c in Xvfb xdpyinfo javac jar curl python3; do command -v "$c" >/dev/null || note "no $c"; done
for p in $PORT_RELAY $PORT_TARGET $PORT_LOG $PORT_API $PORT_PROXY $(seq $PORT_PAIR $((PORT_PAIR + 5))); do
  port_open "$p" && note "port $p in use"
done
pgrep -x cargo >/dev/null && note "a cargo build is running; do not run Burp beside it"
pgrep -x rustc >/dev/null && note "rustc is running"
mkdir -p "$RV_ROOT"
disk=$(df -Pk "$RV_ROOT" | awk 'NR==2 {print int($4 / 1048576)}')
mem=$(awk '/MemAvailable/ {print int($2 / 1048576)}' /proc/meminfo)
echo "free disk: ${disk} GB, available memory: ${mem} GB"
[ "$disk" -ge 15 ] || note "less than 15 GB free"
[ "$mem" -ge 5 ] || note "less than 5 GB of memory available"
[ -f "$TARGET_BIN" ] && sha256sum "$TARGET_BIN"
[ "$bad" = 0 ] && echo OK
exit $bad
