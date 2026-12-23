#!/usr/bin/env bash
# Master-container entrypoint: prepare the shared volumes the sibling containers read,
# then run the control plane. The master runs as root because it needs the Docker socket
# and owns the socket-directory permissions; sibling containers run as uid 10001.
set -euo pipefail

SOCKET_DIR="${NODUS_AIO_SOCKET_DIR:-/var/run/app}"
CADDY_DIR="${NODUS_AIO_CADDY_DIR:-/etc/caddy}"
STATE_DIR="${NODUS_AIO_STATE_DIR:-/var/lib/nodus-aio}"

install -d -m 0775 "${SOCKET_DIR}"
chown 10001:10001 "${SOCKET_DIR}"
chmod 0775 "${SOCKET_DIR}"
# Do not delete sockets here: a master restart must not unlink the sockets of running
# sibling containers. Stale sockets are cleared by the control plane when it recreates
# the stack (`stack::start`).

install -d -m 0775 "${CADDY_DIR}"
install -d -m 0700 "${STATE_DIR}"

log() { printf '[nodus-aio] %s\n' "$*"; }
log "socket directory ${SOCKET_DIR} ready (uid 10001, mode 0775)"

exec /usr/local/bin/nodus-aio
