FROM rust:1-slim-trixie AS build
RUN apt-get update && apt-get install -y --no-install-recommends cmake gcc g++ make && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,target=/src/target \
    cargo build --release --locked -p alertfold-server && cp target/release/alertfold /alertfold && mkdir /data

FROM gcr.io/distroless/cc-debian13:nonroot
COPY --from=build /alertfold /usr/local/bin/alertfold
COPY --from=build --chown=nonroot:nonroot /data /data
WORKDIR /data
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["alertfold"]
CMD ["--config", "/etc/alertfold/alertfold.toml"]
