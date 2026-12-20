#!/usr/bin/env bash
# Poll a Burp REST scan task until it ends (up to 3 h), keeping the latest answer.
cd "$(dirname "$0")"; LOC=$1
rm -f burp-issues.json burp-status.txt burp-end.txt
date -Is > burp-start.txt; echo "task=$LOC" > burp-task.txt
for i in $(seq 1 1080); do
  curl -s -m 60 "http://127.0.0.1:6570/v0.1/scan/$LOC" > burp-scan.tmp && mv burp-scan.tmp burp-issues.json
  ST=$(python3 -I -c "import json;d=json.load(open('burp-issues.json'));m=d.get('scan_metrics',{});print(d.get('scan_status',''),m.get('crawl_and_audit_progress',''),m.get('audit_requests_made',''),len(d.get('issue_events',[])))" 2>/dev/null)
  echo "$(date -Is) $ST" > burp-status.txt
  case "$ST" in succeeded*|failed*|cancelled*) break;; esac
  sleep 10
done
date -Is > burp-end.txt
# Only a scan that ended as succeeded is a result.
case "$ST" in succeeded*) exit 0;; *) echo "scan did not succeed: $ST" >&2; exit 1;; esac
