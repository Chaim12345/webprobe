#!/usr/bin/env bash
# One signed-in WebProbe scan, every option on, against a fresh OWASP NodeGoat.
#
# usage: nodegoat.sh WEBPROBE_HEADLESS OUTDIR LIMIT
#
# Needs docker, sudo, openssl, curl, python3, Chrome and interactsh-server
# (on PATH or in $INTERACTSH). MongoDB, NodeGoat, the Collaborator server and
# the scanner share one network namespace, which has only loopback.
# Exit: 0 the required flaws are reported, 1 not, 2 the run does not count.
set -euo pipefail

[ $# = 3 ] || { sed -n '2,11p' "$0"; exit 2; }
BIN=$(readlink -f "$1")
mkdir -p "$2"
OUT=$(readlink -f "$2")
LIMIT=$3
HERE=$(dirname "$(readlink -f "$0")")
# NodeGoat publishes no image: built from this commit, the one its flaw list
# was written from.
SOURCE=https://github.com/OWASP/NodeGoat.git#c5cb68a7084e4ae7dcc60e6a98768720a81841e8
IMAGE=webprobe-nodegoat
INTERACTSH=$(command -v "${INTERACTSH:-interactsh-server}")
BROWSER=${WEBPROBE_CHROMIUM:-$(command -v google-chrome chromium chromium-browser | head -1)}
NAME=webprobe-nodegoat-$$
DB=$NAME-db
URL=http://127.0.0.1:4000/
# Short, for the browser's socket paths.
W=$(mktemp -d /tmp/wpng.XXXXXX)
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
  docker rm -f "$NAME" "$DB" >/dev/null 2>&1 || true
  sudo rm -rf "$W"
}
trap cleanup EXIT

printf 'nameserver 127.0.0.1\noptions timeout:2 attempts:1\n' >"$W/resolv.conf"
printf 'hosts: files dns\n' >"$W/nsswitch.conf"

docker build -q -t "$IMAGE" "$SOURCE" >/dev/null
docker run -d --name "$DB" --network none mongo:4.4 >/dev/null
docker run -d --name "$NAME" --network "container:$DB" \
  -v "$W/resolv.conf:/etc/resolv.conf:ro" \
  -v "$HERE/keepalive.js:/lab/keepalive.js:ro" \
  -e MONGODB_URI=mongodb://127.0.0.1:27017/nodegoat \
  "$IMAGE" sh -c "until node artifacts/db-reset.js; do sleep 2; done
    exec env NODE_OPTIONS='--require /lab/keepalive.js' node server.js" >/dev/null
PID=$(docker inspect -f '{{.State.Pid}}' "$DB")
ns() { sudo nsenter -t "$PID" -n "$@"; }

up=
for _ in $(seq 120); do
  if ns curl -s -o /dev/null -m 3 "${URL}login"; then up=1; break; fi
  sleep 1
done
[ -n "$up" ] || { docker logs "$NAME" 2>&1 | tail -20; echo "NodeGoat did not start"; exit 2; }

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

# Signed in as a user the database reset creates.
ns curl -s -m 20 -o /dev/null -c "$W/tmp/jar" \
  --data-urlencode userName=user1 --data-urlencode password=User1_123 "${URL}login"
COOKIE="connect.sid=$(awk '/connect.sid/{print $7}' "$W/tmp/jar")"
[ "$(ns curl -s -o /dev/null -m 20 -w '%{http_code}' -H "Cookie: $COOKIE" "${URL}dashboard")" = 200 ] ||
  { echo "could not sign in to NodeGoat"; exit 2; }
echo "${URL}logout" >"$W/exclude.txt"

(
  while sleep 30; do
    printf '%s target=%s scanner_kib=%s\n' "$(date -u +%T)" \
      "$(docker stats --no-stream --format '{{.MemUsage}}' "$NAME" 2>/dev/null | cut -d/ -f1 | tr -d ' ')" \
      "$(ps -C webprobe-headle -o rss= 2>/dev/null | sort -rn | head -1 | tr -d ' ')"
  done
) >"$OUT/mem.log" &
SAMPLER=$!

# Asks the scanner to stop at the limit, which it does by writing its report,
# and ends it 10 minutes later if it has not.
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
  LAB_COOKIE="$COOKIE" \
  "$BIN" --data-dir "$W/data" scan "$URL" \
  --session-cookie-env LAB_COOKIE --scope-exclude-urls exclude.txt \
  --crawl --extended-crawl --extra-checks --desync-checks --discover-params --discover-content \
  --static-js --stored-dom --speed thorough --scan-concurrency 100 \
  --collaborator oast.test --collaborator-wait 30 \
  --check-stats stats.json --logger-export log.jsonl --report report.xml >"$W/scan.log" 2>&1 || rc=$?

[ ! -e "$W/limit-reached" ] || rc=124
echo "$rc $(($(date +%s) - start))" >"$OUT/scan.rc"
# A scan cut at its limit can leave delay payloads queued in the app, which
# then answers late: ask for a few minutes before calling it dead.
for _ in $(seq 30); do
  code=$(ns curl -s -o /dev/null -m 5 -w '%{http_code}' "${URL}login") || true
  [ "$code" != 200 ] || break
  sleep 5
done
echo "$code" >"$OUT/alive"
docker logs "$NAME" >"$OUT/app.log" 2>&1 || true
cleanup
trap - EXIT

verdict=0
python3 -I "$HERE/nodegoat-verdict.py" "$OUT" >"$OUT/summary.md" || verdict=$?
cat "$OUT/summary.md"
exit "$verdict"
