# Source this file (". scripts/fast-build-env.sh") before cargo to use whatever
# build accelerators this machine has. It never fails and never requires a
# tool: with none installed it changes nothing.
#
#   sccache            exported as RUSTC_WRAPPER (a compiled-crate cache that
#                      survives `cargo clean` and is shared between checkouts)
#   mold, else lld     the linker, through RUSTFLAGS, only after a probe link
#                      with the C compiler driver succeeds
#
# Nothing already set is overridden: an existing RUSTC_WRAPPER or RUSTFLAGS is
# left alone. WEBPROBE_FAST_BUILD=0 turns the whole file off. Set
# WEBPROBE_FAST_BUILD_VERBOSE=1 to see what it chose.

_wp_say() { [ "${WEBPROBE_FAST_BUILD_VERBOSE:-0}" = 1 ] && printf 'fast-build-env: %s\n' "$*" >&2; return 0; }

# Does `cc -fuse-ld=$1` link a trivial program? (The driver must know the
# linker and the linker must be on PATH.)
_wp_linker_works() {
    _wp_dir=$(mktemp -d 2>/dev/null) || return 1
    printf 'int main(void){return 0;}\n' > "$_wp_dir/t.c"
    "${CC:-cc}" -fuse-ld="$1" -o "$_wp_dir/t" "$_wp_dir/t.c" >/dev/null 2>&1
    _wp_rc=$?
    rm -rf "$_wp_dir"
    return $_wp_rc
}

if [ "${WEBPROBE_FAST_BUILD:-1}" != 0 ]; then
    if [ -z "${RUSTC_WRAPPER:-}" ] && [ -z "${CARGO_BUILD_RUSTC_WRAPPER:-}" ] && command -v sccache >/dev/null 2>&1; then
        RUSTC_WRAPPER=$(command -v sccache)
        export RUSTC_WRAPPER
        _wp_say "sccache: $RUSTC_WRAPPER"
    else
        _wp_say "sccache: not used"
    fi

    if [ -z "${RUSTFLAGS:-}" ] && [ -z "${CARGO_ENCODED_RUSTFLAGS:-}" ]; then
        _wp_ld=
        for _wp_try in mold lld; do
            case $_wp_try in
                mold) command -v mold >/dev/null 2>&1 || continue ;;
                lld) command -v ld.lld >/dev/null 2>&1 || command -v lld >/dev/null 2>&1 || continue ;;
            esac
            if _wp_linker_works "$_wp_try"; then _wp_ld=$_wp_try; break; fi
        done
        if [ -n "$_wp_ld" ]; then
            RUSTFLAGS="-C link-arg=-fuse-ld=$_wp_ld"
            export RUSTFLAGS
            _wp_say "linker: $_wp_ld"
        else
            _wp_say "linker: default"
        fi
    else
        _wp_say "linker: RUSTFLAGS already set, left alone"
    fi
fi
unset _wp_ld _wp_try _wp_dir _wp_rc
unset -f _wp_linker_works _wp_say 2>/dev/null || true
