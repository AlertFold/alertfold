FROM gcr.io/oss-fuzz-base/base-builder-rust:ubuntu-24-04@sha256:d00c92d66544aff1f020219c68ea9c5fabfd1dce786b4a7fefe1a3672d14ebff

COPY . "$SRC/alertfold"
COPY .clusterfuzzlite/build.sh "$SRC/build.sh"
WORKDIR "$SRC/alertfold"
