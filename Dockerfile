FROM --platform=$BUILDPLATFORM oven/bun:1@sha256:01967713f1169462f5d7a800801b3371a1061262bb44b9425a9049cee5d8eed8 AS web
WORKDIR /web
COPY web/package.json web/bun.lock ./
RUN bun install --frozen-lockfile
COPY locales/ /locales/
COPY web/ ./
RUN bun run build

# Compiles for the architecture of the image on the one that builds it.
FROM --platform=$BUILDPLATFORM tonistiigi/xx:1.10.0@sha256:40fe21f44bb8cddf1eb1226db190d0a984118f62ee02a91b77d99448d28264a6 AS xx

FROM --platform=$BUILDPLATFORM rust:1-slim-trixie@sha256:ad7ede69a91f2774ba938f9beeb7971568f056854f269b7be7b27cfb4d72062e AS build
# tonistiigi/xx is designed to overlay its helper binaries onto /.
# hadolint ignore=DL3067
COPY --from=xx / /
# Debian removes older package versions from security repos, so apt versions stay unpinned.
# hadolint ignore=DL3008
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
FROM gcr.io/distroless/base-nossl-debian13:nonroot@sha256:a6d287ece9070d33e24682f426e24c95f3ee30ca5a5ffc0826d6be87aba0441b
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
