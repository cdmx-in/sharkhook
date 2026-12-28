#!/bin/sh
# Tests, then the Linux and Windows programs in dist/. Windows is cross-built with mingw-w64.
set -eu
cd "$(dirname "$0")/.."
python3 scripts/notices.py --check
cargo test --locked
# Keep this computer's folder names out of the programs.
target=${CARGO_TARGET_DIR:-$PWD/target}
export RUSTFLAGS="--remap-path-prefix=$PWD=/src --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=$target=/target"
export CFLAGS="-ffile-prefix-map=$PWD=/src -ffile-prefix-map=${CARGO_HOME:-$HOME/.cargo}=/cargo"
cargo build --release --locked
cargo build --release --locked --target x86_64-pc-windows-gnu
mkdir -p dist
cp -f "$target/release/sharkhook" dist/sharkhook-linux-x86_64
cp -f "$target/x86_64-pc-windows-gnu/release/sharkhook.exe" dist/sharkhook-windows-x86_64.exe
cp -f LICENSE THIRD-PARTY-NOTICES.txt dist/
(cd dist && sha256sum sharkhook-* THIRD-PARTY-NOTICES.txt > SHA256SUMS)
ls -l dist
