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

if [ ! -d "$work/.git" ]; then
    git clone --quiet "$OBSCURA_REPO" "$work"
fi
cd "$work"
git fetch --quiet origin "refs/tags/$OBSCURA_TAG:refs/tags/$OBSCURA_TAG"
git checkout --quiet --force "$OBSCURA_TAG"
test "$(git rev-parse HEAD)" = "$OBSCURA_COMMIT" || {
    echo "tag $OBSCURA_TAG is not $OBSCURA_COMMIT; refusing to build" >&2
    exit 1
}
git clean --quiet -fdx -e target
for p in "$here"/patches/*.patch; do
    git apply --index "$p"
done
cargo build --release --locked -p obscura-cli --bins
mkdir -p "$dest"
install -m 0755 target/release/obscura target/release/obscura-worker "$dest/"
"$dest/obscura" --version
echo "installed to $dest"
