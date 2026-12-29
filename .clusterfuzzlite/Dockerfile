FROM gcr.io/oss-fuzz-base/base-builder-rust:ubuntu-24-04@sha256:a7dbc7e68e33c4cc6b5fb4457cfbd0403fa9817306903e4fb1e15fed5bf3cf93

# base-builder-rust ships nightly-2025-09-05 (predating stabilized `if let` guards)
# and sets RUSTUP_TOOLCHAIN, which overrides `rustup default` if left unchanged.
ENV RUSTUP_TOOLCHAIN=nightly-2026-11-07
RUN rustup toolchain install "$RUSTUP_TOOLCHAIN" --profile minimal --component rust-src \
    && rustup default "$RUSTUP_TOOLCHAIN"

COPY . "$SRC/alertfold"
COPY .clusterfuzzlite/build.sh "$SRC/build.sh"
WORKDIR "$SRC/alertfold"
