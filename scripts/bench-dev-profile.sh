#!/usr/bin/env bash
# Compares how dependencies are optimized in dev/test builds. Run it on the
# machine whose numbers matter, from the repository root, with nothing else
# using the CPU:
#
#     scripts/bench-dev-profile.sh            # all three variants
#     scripts/bench-dev-profile.sh scoped     # one variant
#
# Variants (each gets its own target directory, so each build starts cold):
#   scoped       app/Cargo.toml as committed: opt-level 2 for rsa,
#                crypto-bigint, crypto-primes and ring only
#   scoped+hot   scoped plus the parser/regex stack a scan test exercises
#                (regex, regex-automata, regex-syntax, aho-corasick, memchr,
#                oxc_parser, oxc_semantic, flate2, miniz_oxide)
#   everything   opt-level 2 for every dependency (the old setting, applied
#                with --config over the committed manifest)
#
# For each variant it prints wall seconds for:
#   cold   cargo test --no-run --workspace --features test-ca --locked
#   tls    the tls keygen tests (webprobe-support lib, filter "tls")
#   core   the core lib tests that start a net::Shared (filter "net::")
#   edit   an incremental rebuild after touching app/core/src/lib.rs
# Use JOBS=n to set cargo's job count (default: cargo's own).
set -u
cd "$(dirname "$0")/../app" || exit 1
variants=${*:-scoped scoped+hot everything}
jobs=${JOBS:+--jobs $JOBS}
hot='regex regex-automata regex-syntax aho-corasick memchr oxc_parser oxc_semantic flate2 miniz_oxide'

secs() { local s=$EPOCHREALTIME; "$@" >/dev/null 2>&1; local rc=$?; awk -v a="$s" -v b="$EPOCHREALTIME" -v rc=$rc 'BEGIN{printf "%.1f%s", b-a, (rc==0?"":"(rc=" rc ")")}'; }

printf '%-12s %8s %8s %8s %8s\n' variant cold tls core edit
for v in $variants; do
    cfg=()
    case $v in
        scoped) ;;
        scoped+hot) for p in $hot; do cfg+=(--config "profile.dev.package.$p.opt-level=2"); done ;;
        everything) cfg+=(--config 'profile.dev.package."*".opt-level=2') ;;
        *) echo "unknown variant $v" >&2; exit 2 ;;
    esac
    export CARGO_TARGET_DIR=${TMPDIR:-/tmp}/wp-bench-$v
    rm -rf "$CARGO_TARGET_DIR"
    cold=$(secs cargo "${cfg[@]}" test $jobs --no-run --workspace --features test-ca --locked)
    tls=$(secs cargo "${cfg[@]}" test $jobs -p webprobe-support --lib --features test-ca --locked tls)
    core=$(secs cargo "${cfg[@]}" test $jobs -p webprobe-core --lib --features test-ca --locked net::)
    touch core/src/lib.rs
    edit=$(secs cargo "${cfg[@]}" test $jobs --no-run -p webprobe-core --lib --features test-ca --locked)
    printf '%-12s %8s %8s %8s %8s\n' "$v" "$cold" "$tls" "$core" "$edit"
done
