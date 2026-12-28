#!/bin/bash
set -euo pipefail

cd "$SRC/alertfold"

# Build all cargo-fuzz targets with optimizations and debug assertions.
cargo fuzz build -O --debug-assertions

target_dir="fuzz/target/x86_64-unknown-linux-gnu/release"
while IFS= read -r target; do
  [ -n "$target" ] || continue
  cp "$target_dir/$target" "$OUT/$target"
  seed_dir="fuzz/corpus_seeds/$target"
  if [ -d "$seed_dir" ]; then
    python3 -c '
import pathlib, sys, zipfile
src, dst = pathlib.Path(sys.argv[1]), sys.argv[2]
with zipfile.ZipFile(dst, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for entry in sorted(src.iterdir()):
        if entry.is_file():
            zf.write(entry, arcname=entry.name)
' "$seed_dir" "$OUT/${target}_seed_corpus.zip"
  fi
done < <(cargo fuzz list)
