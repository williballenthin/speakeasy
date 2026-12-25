#!/bin/sh
# Build the demo page into the directory $1 (default: dist). Serve the directory with a web server, for example
# `python3 -m http.server -d dist`.
#
# Needs the Rust target wasm32-wasip1, clang with the wasm32 target, cmake, xz, and the tools of samples/build.sh.
set -e
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-$here/dist}
mkdir -p "$out/samples"
out=$(cd "$out" && pwd)

(cd "$here/.." && cargo build --locked -p speakeasy-wasm --target wasm32-wasip1 --profile wasm)
cp "$here/../target/wasm32-wasip1/wasm/speakeasy_wasm.wasm" "$out/speakeasy.wasm"
cp "$here/web/index.html" "$here/web/page.js" "$here/web/worker.js" "$here/web/speakeasy.js" "$out"
# The licence of the processor specification in the module.
cp "$here/../../deps/open_sleigh/LICENCE" "$out/open_sleigh-LICENCE.txt"
cp "$here/../../deps/open_sleigh/NOTICE" "$out/open_sleigh-NOTICE.txt"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sh "$here/samples/build.sh" "$work"
cp "$here/samples/samples.json" "$out/samples"
for name in thread_cases_x86.exe seh_cases_x64.exe wdm_test_x64.sys; do
    xz -dc "$here/../../tests/bins/$name.xz" > "$work/$name"
done
for file in "$work"/*; do
    name=$(basename "$file")
    cp "$file" "$out/samples/${name%.*}.bin"
done
