#!/usr/bin/env bash
# Check the .dmg in DIST and copy WebProbe.app out of it to TARGET, as a user does.
#
# Usage: install-dmg.sh DIST TARGET
set -euo pipefail

(cd "$1" && shasum -a 256 -c ./*.sha256)
volume=$(mktemp -d)
hdiutil attach -nobrowse -readonly -mountpoint "$volume" "$1"/*.dmg
trap 'hdiutil detach "$volume" -force' EXIT
[ "$(readlink "$volume/Applications")" = /Applications ]
[ -s "$volume/README.md" ] && [ -s "$volume/THIRD-PARTY-LICENSES.txt" ]
mkdir -p "$2"
ditto "$volume/WebProbe.app" "$2/WebProbe.app"
codesign --verify --deep --strict "$2/WebProbe.app"
