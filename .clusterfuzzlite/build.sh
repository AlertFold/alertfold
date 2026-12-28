#!/bin/bash
set -euo pipefail

cd "$SRC/alertfold"

# Build all cargo-fuzz targets with optimizations and debug assertions.
sanitizer="${SANITIZER:-address}"
# By default -O compiles each crate as one unit, and the server then takes most of
# the build on one core. With 16 the fuzzers are about 15% slower to run.
cargo fuzz build -O --debug-assertions --codegen-units 16 --sanitizer "$sanitizer"

host="$(rustc -vV | sed -n 's/^host: //p')"
target_dir="fuzz/target/$host/release"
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
