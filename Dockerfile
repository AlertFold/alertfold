FROM --platform=$BUILDPLATFORM oven/bun:1 AS web
WORKDIR /web
COPY web/package.json web/bun.lock ./
RUN bun install --frozen-lockfile
COPY web/ ./
RUN bun run build

FROM rust:1-slim-trixie AS build
RUN apt-get update && apt-get install -y --no-install-recommends cmake gcc g++ make && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
COPY --from=web /crates/alertfold-server/pages ./crates/alertfold-server/pages
# Without the pages it would build too, and only say that they are missing.
RUN test -f crates/alertfold-server/pages/index.html
RUN --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,target=/src/target \
    cargo build --release --locked -p alertfold && cp target/release/alertfold /alertfold && mkdir /data

FROM gcr.io/distroless/cc-debian13:nonroot
COPY --from=build /alertfold /usr/local/bin/alertfold
COPY --from=build --chown=nonroot:nonroot /data /data
WORKDIR /data
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["alertfold"]
CMD ["--config", "/etc/alertfold/alertfold.toml"]
