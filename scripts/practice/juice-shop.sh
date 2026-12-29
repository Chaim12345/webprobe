#!/usr/bin/env bash
# One signed-in WebProbe scan, every option on, against a fresh OWASP Juice Shop.
#
# usage: juice-shop.sh WEBPROBE_HEADLESS OUTDIR LIMIT
#
# Needs docker, sudo, openssl, curl, python3, Chrome and interactsh-server
# (on PATH or in $INTERACTSH). The target, the Collaborator server and the
# scanner share the target container's network, which has only loopback.
# Exit: 0 both SQL injections reported, 1 not, 2 the run does not count.
set -euo pipefail

[ $# = 3 ] || { sed -n '2,11p' "$0"; exit 2; }
BIN=$(readlink -f "$1")
mkdir -p "$2"
OUT=$(readlink -f "$2")
LIMIT=$3
HERE=$(dirname "$(readlink -f "$0")")
IMAGE=${JUICE_IMAGE:-bkimminich/juice-shop:v20.5.0@sha256:c9fee339f833aafdcd7da115c9b99409f2766de5e2882f0267838efafbfedd09}
HEAP=${JUICE_HEAP_MB:-8192}
INTERACTSH=$(command -v "${INTERACTSH:-interactsh-server}")
BROWSER=${WEBPROBE_CHROMIUM:-$(command -v google-chrome chromium chromium-browser | head -1)}
NAME=webprobe-juice-$$
URL=http://127.0.0.1:3000/
# Short, for the browser's socket paths.
W=$(mktemp -d /tmp/wpjs.XXXXXX)
chmod 755 "$W"
mkdir -p "$W"/{home,xdg,cfg,data,tmp,oast}

PID=
SAMPLER=
cleanup() {
  [ -z "$SAMPLER" ] || kill "$SAMPLER" 2>/dev/null || true
  sudo pkill -f 'interactsh-server -d oast.test' 2>/dev/null || true
  for f in scan.log report.xml stats.json; do
    [ ! -f "$W/$f" ] || cp "$W/$f" "$OUT/"
  done
  [ ! -f "$W/log.jsonl" ] || gzip -c "$W/log.jsonl" >"$OUT/log.jsonl.gz"
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  sudo rm -rf "$W"
}
trap cleanup EXIT

printf 'nameserver 127.0.0.1\noptions timeout:2 attempts:1\n' >"$W/resolv.conf"
printf 'hosts: files dns\n' >"$W/nsswitch.conf"

docker run -d --name "$NAME" --network none \
  -v "$W/resolv.conf:/etc/resolv.conf:ro" \
  -v "$HERE/keepalive.js:/lab/keepalive.js:ro" \
  -e NODE_OPTIONS="--max-old-space-size=$HEAP --require /lab/keepalive.js" \
  "$IMAGE" >/dev/null
PID=$(docker inspect -f '{{.State.Pid}}' "$NAME")
ns() { sudo nsenter -t "$PID" -n "$@"; }

up=
for _ in $(seq 120); do
  if ns curl -s -o /dev/null -m 3 "$URL"; then up=1; break; fi
  sleep 1
done
[ -n "$up" ] || { docker logs "$NAME" 2>&1 | tail -20; echo "Juice Shop did not start"; exit 2; }

# A private Collaborator under the reserved name oast.test.
(
  cd "$W/oast"
  openssl req -x509 -newkey rsa:2048 -nodes -days 3 -subj '/CN=e2e CA' -keyout ca.key -out ca.pem 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -subj '/CN=oast.test' -keyout leaf.key -out leaf.csr 2>/dev/null
  printf 'subjectAltName=DNS:oast.test,DNS:*.oast.test\n' >ext
  openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 3 -extfile ext -out leaf.pem 2>/dev/null
  cat leaf.pem ca.pem >chain.pem
)
(
  cd "$W/oast"
  exec sudo nsenter -t "$PID" -n env HOME="$W/oast" "$INTERACTSH" -d oast.test -ip 127.0.0.1 -lip 127.0.0.1 \
    -cert chain.pem -privkey leaf.key -se -duc >server.log 2>&1
) &
sleep 3

# A throwaway account with a password made for this run.
# The API takes its token as a bearer, the pages under /profile as a cookie.
PASS=Lab-$(openssl rand -hex 6)
J='Content-Type: application/json'
ns curl -s -m 20 -o /dev/null -H "$J" \
  -d "{\"email\":\"scan@lab.test\",\"password\":\"$PASS\",\"passwordRepeat\":\"$PASS\",\"securityQuestion\":{\"id\":1},\"securityAnswer\":\"x\"}" \
  "${URL}api/Users"
TOKEN=$(ns curl -s -m 20 -H "$J" -d "{\"email\":\"scan@lab.test\",\"password\":\"$PASS\"}" "${URL}rest/user/login" |
  python3 -I -c 'import json,sys;print(json.load(sys.stdin).get("authentication",{}).get("token",""))')
[ -n "$TOKEN" ] || { echo "could not sign in to Juice Shop"; exit 2; }
python3 -I - "$TOKEN" >"$W/rule.json" <<'PY'
import json, sys
action = {"type": "authentication", "enabled": True, "label": "t", "authentication_type": "bearer",
          "token_source": "static", "token": sys.argv[1]}
rule = {"description": "token", "enabled": True, "tools_scope": ["Scanner"], "url_scope": "all",
        "restrict_scope_to_named_params": False, "actions": [action]}
json.dump({"project_options": {"sessions": {"session_handling_rules": {"rules": [rule]}}}}, sys.stdout)
PY

(
  while sleep 30; do
    printf '%s target=%s scanner_kib=%s\n' "$(date -u +%T)" \
      "$(docker stats --no-stream --format '{{.MemUsage}}' "$NAME" 2>/dev/null | cut -d/ -f1 | tr -d ' ')" \
      "$(ps -C webprobe-headle -o rss= 2>/dev/null | sort -rn | head -1 | tr -d ' ')"
  done
) >"$OUT/mem.log" &
SAMPLER=$!

# Asks the scanner to stop at the limit, which it does by writing its report,
# and ends it 10 minutes later if it has not. Not timeout(1): the one of
# newer images killed the scanner outright.
LIMITED='
  limit=$1 reached=$2; shift 2
  "$@" & scan=$!
  ( sleep "$limit" && : >"$reached" && kill -TERM $scan && sleep 600 && kill -KILL $scan ) & watch=$!
  wait $scan; rc=$?
  pkill -P $watch; kill $watch 2>/dev/null
  exit $rc'

start=$(date +%s)
rc=0
# A mount namespace for the resolver, then back to the calling user: the
# browser does not run sandboxed as root.
sudo nsenter -t "$PID" -n unshare -m bash -c '
  mount --make-rprivate / &&
  mount --bind "$1/resolv.conf" "$(readlink -f /etc/resolv.conf)" &&
  mount --bind "$1/nsswitch.conf" "$(readlink -f /etc/nsswitch.conf)" || exit 2
  cd "$1" && shift
  exec setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --init-groups -- "$@"
' _ "$W" bash -c "$LIMITED" _ "$LIMIT" "$W/limit-reached" \
  env -i PATH=/usr/local/bin:/usr/bin:/bin LANG=C.UTF-8 HOME="$W/home" XDG_CONFIG_HOME="$W/xdg" \
  WEBPROBE_CONFIG_DIR="$W/cfg" TMPDIR="$W/tmp" WEBPROBE_EXTRA_CA="$W/oast/ca.pem" WEBPROBE_CHROMIUM="$BROWSER" \
  JUICE_SESSION="token=$TOKEN" \
  "$BIN" --config-file "$W/rule.json" --data-dir "$W/data" scan "$URL" \
  --crawl --extended-crawl --extra-checks --desync-checks --discover-params --discover-content \
  --static-js --stored-dom --speed thorough --scan-concurrency 100 \
  --session-cookie-env JUICE_SESSION \
  --collaborator oast.test --collaborator-wait 30 \
  --check-stats stats.json --logger-export log.jsonl --report report.xml >"$W/scan.log" 2>&1 || rc=$?

[ ! -e "$W/limit-reached" ] || rc=124
echo "$rc $(($(date +%s) - start))" >"$OUT/scan.rc"
ns curl -s -o /dev/null -m 20 -w '%{http_code}' "$URL" >"$OUT/alive" || true
docker logs "$NAME" >"$OUT/app.log" 2>&1 || true
cleanup
trap - EXIT

verdict=0
python3 -I "$HERE/juice-verdict.py" "$OUT" >"$OUT/summary.md" || verdict=$?
cat "$OUT/summary.md"
exit "$verdict"
