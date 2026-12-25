#!/bin/bash
# fresh target on 127.0.0.1:3012 with the logging relay on 3011. usage: start_target.sh RUNDIR
D=$1; mkdir -p $D; cd ${W:?work folder}/target
for f in $D/target.pid $D/relay.pid; do [ -f $f ] && kill $(cat $f) 2>/dev/null; done; sleep 1
setsid ./demo-target -addr 127.0.0.1:3012 > $D/target.log 2>&1 & echo $! > $D/target.pid
setsid python3 -I ${REPO}/qa/baseline-2026-12-12/log_relay.py 3011 3012 $D/counts.json > $D/relay.log 2>&1 & echo $! > $D/relay.pid
for i in $(seq 50); do curl --noproxy '*' -s -m 1 -o /dev/null http://127.0.0.1:3011/ && break; sleep 0.2; done
