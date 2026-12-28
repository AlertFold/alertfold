#!/bin/bash
set -euo pipefail

cd "$SRC/alertfold"

# Build all cargo-fuzz targets with optimizations and debug assertions.
cargo fuzz build -O --debug-assertions

target_dir="fuzz/target/x86_64-unknown-linux-gnu/release"
while IFS= read -r target; do
  [ -n "$target" ] || continue
  cp "$target_dir/$target" "$OUT/$target"
done < <(cargo fuzz list)
