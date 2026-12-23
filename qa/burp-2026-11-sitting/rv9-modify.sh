#!/usr/bin/env bash
# #1455: the markup Burp's response modification writes. One page, fetched
# directly and then through the proxy with every modification on.
set -euo pipefail
. "$(dirname "$0")/env.sh"
d=$(run_dir rv9-modify)
need_free $PORT_LOG
trap cleanup EXIT
spawn server "$d/server.out" python3 -I "$HERE/fixtures.py" $PORT_LOG "$d/requests.jsonl"
wait_port $PORT_LOG 30
user_config "$d/user.json"
project_config "$d/project.json" modify
start_burp "$d" "$BURP_JAR"
sleep 10
page=http://127.0.0.1:$PORT_LOG/modify
curl -sS -m 20 --noproxy '*' -D "$d/original.head" -o "$d/original.html" "$page"
curl -sS -m 20 --noproxy '' -x http://127.0.0.1:$PORT_PROXY -D "$d/burp.head" -o "$d/burp.html" "$page"
for f in original burp; do sed 's/></>\n</g' "$d/$f.html" >"$d/$f.lines"; done
diff -u "$d/original.lines" "$d/burp.lines" >"$d/modify.diff" || true
[ -s "$d/modify.diff" ] || die "Burp changed nothing: the response_modification keys were not applied"
touch "$d/DONE"
echo "response modification saved: $d"
