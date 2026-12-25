#!/bin/bash
# WebProbe full scan under the 2026-12-12 conditions, run inside netns "parity" (loopback only).
# usage: ip netns exec parity wp_scan.sh OUTDIR
D=$1; P=${W:?work folder}
mkdir -p "$D"/{home,xdg,cfg,data,tmp}; cd "$D"
$P/tools/start_target.sh "$D"
bash $P/tools/sample.sh > sample.log 2>&1 & S=$!
mapfile -t URLS < $P/target/urls.txt
date -Is > wp-start.txt
env -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C.UTF-8 HOME="$D/home" XDG_CONFIG_HOME="$D/xdg" WEBPROBE_CONFIG_DIR="$D/cfg" TMPDIR="$D/tmp" \
  $P/bin/webprobe-headless --data-dir "$D/data" scan "${URLS[@]}" --crawl --report "$D/wp-report.xml" > wp-scan.log 2>&1
echo "exit=$?" > wp-status.txt; date -Is > wp-end.txt
kill $S; sleep 7; $P/tools/stop_target.sh "$D"
