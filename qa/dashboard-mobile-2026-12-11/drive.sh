#!/bin/bash
set -u
D=/var/tmp/f28m; BIN=/root/.cache/cargo-target/debug/webprobe-headless
KEY=k$(head -c 9 /dev/urandom | od -An -tx1 | tr -d ' \n')
rm -rf $D/data && mkdir -p $D/data $D/shots
cat > $D/user.json <<EOF
{"user_options":{"misc":{"api":{"enabled":true,"port":11339,"keys":["$KEY"],"dashboard_only":true}}}}
EOF
python3 -I /var/tmp/wt-f03/qa/uat/fixtures/local_origin.py --port 17667 > $D/origin.log 2>&1 & ORG=$!
sleep 1
rm -f $D/p.wpp
timeout 300 $BIN --data-dir $D/data scan http://127.0.0.1:17667/seed/html --speed fast --project $D/p.wpp > $D/scan.log 2>&1
echo "scan exit $?; $(grep -ciE 'issue' $D/scan.log) issue lines"; tail -3 $D/scan.log
$BIN --user-config-file $D/user.json --unpause-spider-and-scanner --data-dir $D/data proxy --port 16569 --project $D/p.wpp --seconds 150 > $D/wp.log 2>&1 & WP=$!
for i in $(seq 1 60); do curl -s -o /dev/null http://127.0.0.1:11339/ && break; sleep 1; done
for p in / /seed/html /seed/html?x=1; do curl -s -o /dev/null -x http://127.0.0.1:16569 "http://127.0.0.1:17667$p"; done
sleep 15
echo "unkeyed: $(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:11339/v0.1/dashboard)"
echo "keyed:   $(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:11339/$KEY/v0.1/dashboard)"
rm -rf $D/chrome; node $D/mobile.mjs "http://127.0.0.1:11339/$KEY/v0.1/dashboard" $D/shots 2>&1 | tail -40
kill $WP $ORG 2>/dev/null
grep -iE "error|panic" $D/wp.log | head -5
