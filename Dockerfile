FROM --platform=$BUILDPLATFORM oven/bun:1 AS web
WORKDIR /web
COPY web/package.json web/bun.lock ./
RUN bun install --frozen-lockfile
COPY web/ ./
RUN bun run build

# Compiles for the architecture of the image on the one that builds it.
FROM --platform=$BUILDPLATFORM tonistiigi/xx:1.10.0 AS xx

FROM --platform=$BUILDPLATFORM rust:1-slim-trixie AS build
COPY --from=xx / /
RUN apt-get update && apt-get install -y --no-install-recommends clang cmake lld make && rm -rf /var/lib/apt/lists/*
ARG TARGETPLATFORM
RUN xx-apt-get update && xx-apt-get install -y --no-install-recommends gcc libc6-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
COPY --from=web /crates/alertfold-server/pages ./crates/alertfold-server/pages
# Without the pages it would build too, and only say that they are missing.
RUN test -f crates/alertfold-server/pages/index.html
# One unit and all of it optimized together: slower to build, less to download.
RUN --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,id=alertfold-gnu,target=/src/target \
    CARGO_PROFILE_RELEASE_LTO=fat CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 \
    xx-cargo build --release --locked -p alertfold \
    && cp "target/$(xx-cargo --print-target-triple)/release/alertfold" /alertfold \
    && xx-verify /alertfold && mkdir /data \
    && scripts/licenses.sh "$(xx-cargo --print-target-triple)" > /LICENSES && test -s /LICENSES \
    && cp "/usr/lib/$(xx-info triple)/libgcc_s.so.1" /

# Only the C library, certificates and time zones. With musl it would be 5 MB less to
# download, but it stores alerts a third slower.
FROM gcr.io/distroless/base-nossl-debian13:nonroot
COPY --from=build /libgcc_s.so.1 /usr/lib/
COPY --from=build /alertfold /usr/local/bin/alertfold
# The license of Alertfold, and those of the libraries in it.
COPY LICENSE /usr/share/licenses/alertfold/LICENSE
COPY --from=build /LICENSES /usr/share/licenses/alertfold/LIBRARIES
COPY --from=build --chown=nonroot:nonroot /data /data
WORKDIR /data
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["alertfold"]
CMD ["--config", "/etc/alertfold/alertfold.toml"]
