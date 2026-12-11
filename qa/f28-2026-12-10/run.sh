#!/bin/sh
cd /var/tmp/f28
BIN=/root/.cache/cargo-target/debug/webprobe-headless
python3 -I fixture.py > fixture.log 2>&1 &
FX=$!
sleep 1
HOME=/var/tmp/f28/home timeout 600 $BIN --user-config-file /var/tmp/f28/api.json proxy --port 18792 --seconds 560 > wp.log 2>&1 &
WP=$!
sleep 6
grep -i "rest api" wp.log
python3 -I drive.py /var/tmp/f28 2>&1 | tail -5
node browse.cjs /var/tmp/f28 2>&1 | tail -10
kill $FX $WP 2>/dev/null
exit 0
