#!/usr/bin/env bash
# WebProbe alone on the URLs of the rows Burp has found so far (an early look at misses).
cd "$(dirname "$0")"; mapfile -t U < pre-urls.txt
./webprobe-headless --data-dir "$PWD/wp-data-pre" scan "${U[@]}" --report "$PWD/pre-report.xml" > pre-scan.log 2>&1
echo "exit=$?" > pre-status.txt
