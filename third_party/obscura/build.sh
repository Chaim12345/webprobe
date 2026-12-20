#!/usr/bin/env bash
# Build the WebProbe build of Obscura: upstream at the pinned tag plus the
# patches in patches/, installed to ~/.local/opt/obscura (where WebProbe
# looks for it; WEBPROBE_OBSCURA overrides).
#
#   third_party/obscura/build.sh [WORKDIR]
#
# Needs git, a Rust toolchain and network access to github.com (the source,
# and the prebuilt V8 library deno_core's build script downloads).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=/dev/null
. "$here/UPSTREAM"
work="${1:-${TMPDIR:-/tmp}/webprobe-obscura-build}"
dest="${OBSCURA_DEST:-$HOME/.local/opt/obscura}"

# The upstream source is the submodule third_party/obscura/upstream, pinned
# to OBSCURA_COMMIT. It is never built in place (the patches would leave it
# dirty): the build works on a clone of it. Without the submodule checked
# out, the source comes from OBSCURA_REPO as before.
source_repo="$OBSCURA_REPO"
if [ -e "$here/upstream/.git" ]; then
    source_repo="$here/upstream"
fi
if [ ! -d "$work/.git" ]; then
    git clone --quiet "$source_repo" "$work"
fi
cd "$work"
git fetch --quiet "$source_repo" "$OBSCURA_COMMIT" 2>/dev/null ||
    git fetch --quiet "$source_repo" "refs/tags/$OBSCURA_TAG:refs/tags/$OBSCURA_TAG"
git checkout --quiet --force "$OBSCURA_COMMIT"
test "$(git rev-parse HEAD)" = "$OBSCURA_COMMIT" || {
    echo "tag $OBSCURA_TAG is not $OBSCURA_COMMIT; refusing to build" >&2
    exit 1
}
git clean --quiet -fdx -e target
for p in "$here"/patches/*.patch; do
    git apply --index "$p"
done
cargo build --release --locked -p obscura-cli --bins
# The binaries are in cargo's target directory, which a user's cargo
# configuration (build.target-dir) or CARGO_TARGET_DIR may move out of the
# source tree.
target_dir="$(cargo metadata --format-version 1 --no-deps |
    sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')"
target_dir="${target_dir:-target}"
mkdir -p "$dest"
install -m 0755 "$target_dir/release/obscura" "$target_dir/release/obscura-worker" "$dest/"
"$dest/obscura" --version
echo "installed to $dest"
