#!/usr/bin/env bash
# WebProbe side of the 2026-12-07 baseline (#609): the headless binary built
# from the parity tip, the same seed URLs as the Burp scan, a Burp-format XML
# report. Its settings and CA live under ./wp-data, not the user's.
set -u
cd "$(dirname "$0")"
WT=${WT:?set WT to a checkout of the tree to measure}
( cd "$WT/app" && find . -maxdepth 3 \( -name lib.rs -o -name main.rs \) -path '*/src/*' -exec touch {} + \
  && cargo build --bin webprobe-headless ) > wp-build.log 2>&1 || { echo "build failed" > wp-status.txt; exit 1; }
rm -f wp-report.xml wp-status.txt ./webprobe-headless
BIN=$(cd "$WT/app" && cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/debug/webprobe-headless
cp "$BIN" ./webprobe-headless || { echo "copy failed" > wp-status.txt; exit 1; }
# The commit, and whether the tree that was built differs from it.
( cd "$WT" && git rev-parse HEAD && git status --porcelain | wc -l | sed 's/^/uncommitted files: /' ) > wp-commit.txt
date -Is > wp-start.txt; echo running > wp-status.txt
mapfile -t URLS < urls.txt
./webprobe-headless --data-dir "$PWD/wp-data" scan "${URLS[@]}" --crawl --report "$PWD/wp-report.xml" > wp-scan.log 2>&1
RC=$?; echo "exit=$RC" > wp-status.txt; date -Is > wp-end.txt
[ "$RC" -eq 0 ] && [ -s wp-report.xml ] || exit 1
