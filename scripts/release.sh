#!/bin/sh
# Tests, then the Linux and Windows programs in dist/. Windows is cross-built with mingw-w64.
set -eu
cd "$(dirname "$0")/.."
cargo test --locked
cargo build --release --locked
cargo build --release --locked --target x86_64-pc-windows-gnu
mkdir -p dist
cp -f target/release/sharkhook dist/sharkhook-linux-x86_64
cp -f target/x86_64-pc-windows-gnu/release/sharkhook.exe dist/sharkhook-windows-x86_64.exe
(cd dist && sha256sum sharkhook-* > SHA256SUMS)
ls -l dist
