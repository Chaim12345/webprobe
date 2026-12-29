#!/usr/bin/env bash
# Make the Windows installer from the .zip that scripts/package.py packed.
# Runs on Linux too: it needs unzip and makensis (Debian and Ubuntu: nsis).
#
# Usage: windows-setup.sh ZIP OUT_DIR
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
zip=$1
mkdir -p "$2"
out=$(cd "$2" && pwd)
name=$(basename "$zip" .zip)
version=${name#webprobe-}
version=${version%%-*}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

unzip -q "$zip" -d "$work"
makensis -V2 -WX "-DVERSION=$version" "-DFILES=$work/$name" "-DOUT=$out/$name-setup.exe" "$here/windows-setup.nsi"
cd "$out"
sha256sum "$name-setup.exe" | tee "$name-setup.exe.sha256"
