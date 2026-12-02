#!/usr/bin/env bash
# Seed a small, deterministic history through the local WebProbe proxy.
#
# Defaults are the QA rig: proxy 127.0.0.1:6566, fixture origin 127.0.0.1:17666.
# Override UAT_ORIGIN to point at another approved test host; the requests are
# plain GET/HEAD/POST of the fixture paths below and never scan or fuzz.
#
# The script keeps going when one request fails and prints a summary, so a
# single fixture error does not leave the history half-seeded.

set -uo pipefail

proxy_port="${QA_PROXY_PORT:-6566}"
proxy="http://127.0.0.1:${proxy_port}"
origin="${UAT_ORIGIN:-http://127.0.0.1:17666}"

ok=0
fail=0

report() {
  local rc=$1
  shift
  if [ "$rc" -eq 0 ]; then
    ok=$((ok + 1))
  else
    fail=$((fail + 1))
  fi
}

# GET/POST with a real method: --request is correct here.
request() {
  local method="$1"
  local url="$2"
  shift 2
  curl --silent --show-error --max-time 4 \
    --noproxy "" --proxy "$proxy" \
    --request "$method" --output /dev/null \
    --write-out "${method} %{http_code} %{url_effective}\n" \
    "$@" "$url"
  report $?
}

# HEAD must use --head: --request HEAD makes curl expect a response body and
# report a spurious "bytes missing" error on a correct Content-Length.
request_head() {
  local url="$1"
  curl --silent --show-error --max-time 4 \
    --noproxy "" --proxy "$proxy" \
    --head --output /dev/null \
    --write-out "HEAD %{http_code} %{url_effective}\n" \
    "$url"
  report $?
}

request GET "${origin}/seed/plain?case=get"
request_head "${origin}/seed/plain?case=head"
request GET "${origin}/seed/html?case=html"
request GET "${origin}/seed/json?case=json"
request GET "${origin}/seed/redirect?case=redirect"
request GET "${origin}/seed/missing?case=not-found"
request POST "${origin}/seed/echo?case=post" \
  --header 'Content-Type: application/x-www-form-urlencoded' \
  --data 'suite=webprobe-uat&case=post'

printf 'seeded %d request(s), %d failure(s) via %s -> %s\n' "$ok" "$fail" "$proxy" "$origin"
[ "$fail" -eq 0 ]
