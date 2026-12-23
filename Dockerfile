# syntax=docker/dockerfile:1

# The Nodus AIO master container: a Nextcloud-AIO-style installer.
#
# It owns /var/run/docker.sock, serves the setup wizard/API on port 8080 and creates one
# sibling container per Nodus role on a private bridge network. Services meet the ingress
# on Unix sockets in the shared `nodus-aio-sockets` volume at /var/run/app.
#
#   docker build -t nodus-aio:dev .
#   docker run -d --name nodus-aio-master -p 8080:8080 \
#     -v /var/run/docker.sock:/var/run/docker.sock \
#     -v nodus-aio-state:/var/lib/nodus-aio \
#     -v nodus-aio-sockets:/var/run/app \
#     -v nodus-aio-caddy:/etc/caddy \
#     nodus-aio:dev
#
# The master needs the three named volumes so it can set socket permissions and write
# the generated Caddyfile into the volume the caddy sibling mounts read-only.

ARG RUST_VERSION=1-bookworm
FROM rust:${RUST_VERSION} AS build
WORKDIR /src

# Compile dependencies first so source-only changes reuse the registry and build cache.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src && printf 'fn main() {}\n' > src/main.rs \
 && cargo build --release --locked

COPY src ./src
COPY assets ./assets
# Cargo's mtime check needs the real sources newer than the placeholder binary.
RUN touch src/main.rs \
 && cargo build --release --locked --bin nodus-aio

FROM debian:bookworm-slim AS runtime
ENV DEBIAN_FRONTEND=noninteractive \
    NODUS_AIO_STATE_DIR=/var/lib/nodus-aio \
    NODUS_AIO_BIND=0.0.0.0:8080 \
    DOCKER_SOCKET=/var/run/docker.sock

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl tini \
 && rm -rf /var/lib/apt/lists/*

COPY --from=build /src/target/release/nodus-aio /usr/local/bin/nodus-aio
COPY entrypoint.sh /usr/local/bin/entrypoint
RUN chmod 0755 /usr/local/bin/entrypoint /usr/local/bin/nodus-aio

# The master runs as root: it must open the Docker socket and chown the shared socket
# volume to uid 10001 before any service container starts. Only this image receives
# /var/run/docker.sock; the sibling role containers never do.
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8080/api/health >/dev/null || exit 1
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/entrypoint"]
