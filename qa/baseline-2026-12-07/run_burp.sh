#!/usr/bin/env bash
# Burp side of the 2026-12-07 baseline (#609): a second, headless Burp with a
# temporary project and the REST API on 127.0.0.1:6570, one crawl-and-audit of
# the local Juice Shop, issues written to burp-issues.json. Nothing here
# touches the user's Burp settings: the API is switched on by a config file
# passed on the command line. That API has no key and listens on loopback
# only: run this on a machine whose local users you trust, and stop the
# instance when the scan ends (the script does).
set -u
cd "$(dirname "$0")"
rm -f burp-issues.json burp-status.txt burp-end.txt
# Port 6570 must be free: a Burp already there would get the scan instead.
if curl -s -m 2 -o /dev/null http://127.0.0.1:6570/v0.1/; then echo "something already answers on 127.0.0.1:6570" >&2; exit 1; fi
TARGET=${1:-http://127.0.0.1:3011/}
for i in $(seq 1 100); do curl -s -m 2 -o /dev/null "$TARGET" && break; sleep 3; done
/opt/BurpSuite/jre/bin/java -Djava.awt.headless=true -Xmx3g -jar /opt/BurpSuite/burpsuite.jar \
  --user-config-file="$PWD/burp-user.json" --unpause-spider-and-scanner > burp.log 2>&1 &
echo $! > burp.pid
for i in $(seq 1 60); do curl -s -m 2 -o /dev/null http://127.0.0.1:6570/v0.1/ && break; sleep 3; done
date -Is > burp-start.txt
LOC=$(curl -s -m 20 -D - -o /dev/null -X POST http://127.0.0.1:6570/v0.1/scan \
  -H 'Content-Type: application/json' --data-binary @urls.json | tr -d '\r' | awk 'tolower($1)=="location:"{print $2}')
echo "task=$LOC" > burp-task.txt
[ -z "$LOC" ] && { echo "scan not started" >> burp-task.txt; exit 1; }
# Up to 3 hours.
for i in $(seq 1 1080); do
  curl -s -m 30 "http://127.0.0.1:6570/v0.1/scan/$LOC" > burp-scan.tmp && mv burp-scan.tmp burp-issues.json
  ST=$(python3 -I -c "import json;print(json.load(open('burp-issues.json')).get('scan_status',''))" 2>/dev/null)
  echo "$(date -Is) $ST" > burp-status.txt
  case "$ST" in succeeded|failed|cancelled) break;; esac
  sleep 10
done
date -Is > burp-end.txt
kill "$(cat burp.pid)" 2>/dev/null
case "$ST" in succeeded*) exit 0;; *) echo "scan did not succeed: $ST" >&2; exit 1;; esac
