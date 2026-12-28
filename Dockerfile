FROM rust:1.96-bookworm AS source
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/ ./crates/

FROM source AS server-build
RUN cargo build --release --locked -p ycall-server

FROM debian:bookworm-slim AS runtime-base
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 ycall \
    && useradd --uid 10001 --gid ycall --no-create-home ycall \
    && mkdir -p /app/data \
    && chown 10001:10001 /app/data
WORKDIR /app

# Keep the default build server-only. Communication deployment does not build Web assets.
FROM runtime-base AS server
COPY --from=server-build /src/target/release/ycall-server /usr/local/bin/ycall-server
USER 10001:10001
ENV YCALL_BIND=0.0.0.0:21847 YCALL_DATABASE=/app/data/ycall.sqlite3 YCALL_HEALTH_BIND=127.0.0.1:29158
EXPOSE 21847/tcp 27613/udp
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD-SHELL curl --fail --silent --max-time 3 "http://${YCALL_HEALTH_BIND}/api/ycall/health" > /dev/null || exit 1
STOPSIGNAL SIGTERM
ENTRYPOINT ["ycall-server"]
CMD ["serve"]
