FROM gcr.io/oss-fuzz-base/base-builder-rust:ubuntu-24-04@sha256:d00c92d66544aff1f020219c68ea9c5fabfd1dce786b4a7fefe1a3672d14ebff

# base-builder-rust ships nightly-2025-09-05 (predating stabilized `if let` guards)
# and sets RUSTUP_TOOLCHAIN, which overrides `rustup default` if left unchanged.
ENV RUSTUP_TOOLCHAIN=nightly-2026-11-07
RUN rustup toolchain install "$RUSTUP_TOOLCHAIN" --profile minimal --component rust-src \
    && rustup default "$RUSTUP_TOOLCHAIN"

COPY . "$SRC/alertfold"
COPY .clusterfuzzlite/build.sh "$SRC/build.sh"
WORKDIR "$SRC/alertfold"
