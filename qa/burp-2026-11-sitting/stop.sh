#!/usr/bin/env bash
# Stop everything this sitting started (and nothing else), and remove the
# copied Burp preferences, which hold the licence.
. "$(dirname "$0")/env.sh"
for p in burp relay target server xvfb; do stop_one $p; done
rm -rf "$RV_ROOT/home" "$RV_ROOT/jtmp"
echo stopped
