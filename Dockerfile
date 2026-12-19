FROM rust:1.99-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends cmake protobuf-compiler git ca-certificates
WORKDIR /src
RUN git clone --depth=1 -b 0.10.0 https://github.com/scsibug/nostr-rs-relay.git . \
    && test "$(git rev-parse HEAD)" = "b5c1f642e4f4c3b9c54f5d18d66f4c53642076b4"
RUN cargo build --locked --release --bin nostr-rs-relay

FROM node:24-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libssl3 libsqlite3-0 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /src/target/release/nostr-rs-relay /app/
COPY --from=build /src/LICENSE /usr/share/doc/nostr-rs-relay/LICENSE
COPY relay/ /app/
USER node
EXPOSE 8080
CMD ["/app/nostr-rs-relay","--config","/app/official.toml","--db","/state"]
