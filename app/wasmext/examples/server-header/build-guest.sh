#!/bin/sh
# Build the F-25 sample guest (design 6.8) for wasm32-unknown-unknown and
# place the artifact next to this script as server-header.wasm.
#
# Determinism is load-bearing: CI rebuilds this and asserts the bytes are
# identical to the committed artifact (the acceptance test asserts its
# sha256). Build with the pinned CI toolchain: RUSTUP_TOOLCHAIN=1.100.0.
# Usage: sh build-guest.sh
set -e
cd "$(dirname "$0")"
cargo build --release --target wasm32-unknown-unknown
cp target/wasm32-unknown-unknown/release/webprobe_wasm_sample_server_header.wasm server-header.wasm
sha256sum server-header.wasm
