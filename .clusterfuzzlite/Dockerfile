FROM gcr.io/oss-fuzz-base/base-builder-rust:ubuntu-24-04@sha256:ab49763e8c5e047ad1c5369c48ddbef4dadb52981b299ceb0c3238c2f822e18f

# base-builder-rust ships nightly-2025-09-05 (predating stabilized `if let` guards)
# and sets RUSTUP_TOOLCHAIN, which overrides `rustup default` if left unchanged.
ENV RUSTUP_TOOLCHAIN=nightly-2026-11-07
RUN rustup toolchain install "$RUSTUP_TOOLCHAIN" --profile minimal --component rust-src \
    && rustup default "$RUSTUP_TOOLCHAIN"

COPY . "$SRC/alertfold"
COPY .clusterfuzzlite/build.sh "$SRC/build.sh"
WORKDIR "$SRC/alertfold"
