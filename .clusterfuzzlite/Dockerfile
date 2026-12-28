FROM gcr.io/oss-fuzz-base/base-builder-rust:ubuntu-24-04@sha256:d00c92d66544aff1f020219c68ea9c5fabfd1dce786b4a7fefe1a3672d14ebff

# base-builder-rust ships a 2025-09 nightly predating stabilized `if let` guards.
RUN rustup toolchain install nightly-2026-11-07 --profile minimal \
    && rustup default nightly-2026-11-07

COPY . "$SRC/alertfold"
COPY .clusterfuzzlite/build.sh "$SRC/build.sh"
WORKDIR "$SRC/alertfold"
