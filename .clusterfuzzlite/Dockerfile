FROM gcr.io/oss-fuzz-base/base-builder-rust:ubuntu-24-04@sha256:503035e2840f0e084684762b6b1ba4e5bde4a9999f2246ce9d4772f670812ea2

# base-builder-rust ships nightly-2025-09-05 (predating stabilized `if let` guards)
# and sets RUSTUP_TOOLCHAIN, which overrides `rustup default` if left unchanged.
ENV RUSTUP_TOOLCHAIN=nightly-2026-11-07
RUN rustup toolchain install "$RUSTUP_TOOLCHAIN" --profile minimal --component rust-src \
    && rustup default "$RUSTUP_TOOLCHAIN"

COPY . "$SRC/alertfold"
COPY .clusterfuzzlite/build.sh "$SRC/build.sh"
WORKDIR "$SRC/alertfold"
