#!/usr/bin/env bash
# RV-9: maintain-session extra requests, and "more complete" against "most
# complete". Three REST scans of the small site in fixtures.py, signed in.
set -euo pipefail
. "$(dirname "$0")/env.sh"
if [ -f "$RV_ROOT/runs/rv9-crawl/DONE" ] && [ "${FORCE:-0}" != 1 ]; then echo "already done"; exit 0; fi
d=$(run_dir rv9-crawl)
need_free $PORT_LOG $PORT_API
trap 'cleanup; rm -f "$d"/scan-*.body' EXIT

# Made up for this run; they exist only inside the fixture.
export RV_USER=u$(head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n')
export RV_PASS=p$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')

user_config "$d/user.json"
project_config "$d/project.json"
start_burp "$d" "$BURP_JAR"
wait_port $PORT_API 120

scan() {   # name strategy
  spawn server "$d/server-$1.out" python3 -I "$HERE/fixtures.py" $PORT_LOG "$d/$1.jsonl"
  wait_port $PORT_LOG 30
  (umask 077; python3 -I -c 'import json, os, sys
body = {"urls": ["http://127.0.0.1:%s/app/" % sys.argv[1]],
        "application_logins": [{"type": "UsernameAndPasswordLogin",
                                "username": os.environ["RV_USER"], "password": os.environ["RV_PASS"]}]}
if sys.argv[2]:
    body["scan_configurations"] = [{"type": "NamedConfiguration", "name": sys.argv[2]}]
json.dump(body, sys.stdout)' $PORT_LOG "$2" >"$d/scan-$1.body")
  task=$(python3 -I "$HERE/rest.py" submit $PORT_API "$d/scan-$1.body")
  python3 -I "$HERE/rest.py" poll $PORT_API "$task" "$d/$1-issues.json" "$RV_ROOT/pids/burp"
  rm -f "$d/scan-$1.body"
  stop_one server
}
scan default ""
scan more "Crawl strategy - more complete"
scan most "Crawl strategy - most complete"
touch "$d/DONE"
echo "crawl jobs finished: $d"
