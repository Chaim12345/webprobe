#!/usr/bin/env bash
# Checks scripts/fast-build-env.sh with fake tools on PATH: nothing installed,
# only sccache, a working mold, a broken lld, and the opt-outs. No cargo needed.
set -u
here=$(cd "$(dirname "$0")" && pwd)
fail=0
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
base=/usr/bin:/bin

mk() { # mk dir name body
    mkdir -p "$1"; printf '#!/bin/sh\n%s\n' "$3" > "$1/$2"; chmod +x "$1/$2"
}
# A fake C driver: accepts -fuse-ld=mold and -fuse-ld=lld only if told to.
mkcc() { mk "$1" cc "case \"\$*\" in *-fuse-ld=mold*) exit ${2:-0};; *-fuse-ld=lld*) exit ${3:-1};; esac; exit 0"; }

run() { # run PATH [env...] -> prints "wrapper|rustflags"
    local p=$1; shift
    env -i PATH="$p" HOME="$tmp" "$@" bash -c ". '$here/fast-build-env.sh'; echo \"\${RUSTC_WRAPPER:-}|\${RUSTFLAGS:-}\""
}
check() { # check name expected actual
    if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: expected '$2' got '$3'"; fail=1; fi
}

check "no tools: nothing changes" "|" "$(run "$base")"

mk "$tmp/s" sccache true
check "sccache only" "$tmp/s/sccache|" "$(run "$tmp/s:$base")"

mk "$tmp/m" mold true; mkcc "$tmp/m" 0 1
check "mold present and links" "|-C link-arg=-fuse-ld=mold" "$(run "$tmp/m:$base" CC="$tmp/m/cc")"

mk "$tmp/l" ld.lld true; mkcc "$tmp/l" 1 0
check "lld used when no mold" "|-C link-arg=-fuse-ld=lld" "$(run "$tmp/l:$base" CC="$tmp/l/cc")"

mk "$tmp/b" ld.lld true; mkcc "$tmp/b" 1 1
check "lld on PATH but probe link fails: default" "|" "$(run "$tmp/b:$base" CC="$tmp/b/cc")"

mk "$tmp/both" mold true; mk "$tmp/both" ld.lld true; mkcc "$tmp/both" 0 0
check "mold wins over lld" "|-C link-arg=-fuse-ld=mold" "$(run "$tmp/both:$base" CC="$tmp/both/cc")"

check "user RUSTFLAGS left alone" "|-C opt-level=1" "$(run "$tmp/m:$base" CC="$tmp/m/cc" RUSTFLAGS="-C opt-level=1")"
check "user RUSTC_WRAPPER left alone" "/x/mine|" "$(run "$tmp/s:$base" RUSTC_WRAPPER=/x/mine)"
check "opt-out" "|" "$(run "$tmp/s:$tmp/m:$base" CC="$tmp/m/cc" WEBPROBE_FAST_BUILD=0)"
[ $fail = 0 ] && echo "all fast-build-env checks passed"
exit $fail
