# Nodus AIO master container

A Nextcloud-AIO-style installer for [Nodus](https://github.com/nodus-social/nodus).
This repository publishes the **master container** (`ghcr.io/nodus-social/nodus-aio`):
it owns the Docker socket, serves a setup wizard/API, and starts one sibling container
per Nodus role on the same Docker host.

It replaces the former single-container all-in-one image that lived in the root
superproject. The Nodus backend, web client and recommender are still built and published
from their own repositories; this repo only orchestrates their published images.

## Quick start

Only the container engine socket needs to be mounted. On first boot, the master
automatically creates the `nodus-aio-state`, `nodus-aio-sockets`, and `nodus-aio-caddy`
named volumes and spawns an ephemeral `nodus-aio-updater` container to self-replace with
them attached (set `NODUS_AIO_AUTO_BOOTSTRAP=false` if you pre-mount custom volumes):

```sh
docker run -d --name nodus-aio-master --restart unless-stopped \
  -p 127.0.0.1:8080:8080 \
  -v /var/run/docker.sock:/var/run/docker.sock \
  ghcr.io/nodus-social/nodus-aio:latest

# Wait a few seconds for first-boot volume bootstrap to finish, then read the passphrase:
docker logs nodus-aio-master | grep passphrase
```

Open `http://127.0.0.1:8080`, unlock with the generated passphrase, fill in the domain,
public base URL and first administrator, then **Save & start stack**. The wizard writes the
configuration and Caddyfile, pulls the images if needed, creates the containers and waits
for Postgres to become healthy before starting the rest.

Keep the master interface private: it can control the Docker daemon. Bind it to loopback
(as above) or put it behind your own authenticated proxy; do not expose port 8080 publicly.
The passphrase is stored in the `nodus-aio-state` volume at
`/var/lib/nodus-aio/passphrase` and printed once on first boot.

## Containers the master runs

One container per role, all labelled `nodus.aio.managed=true`, `nodus.aio.role=<role>`
and `nodus.aio.revision=per-role-v1` (the current stack revision):

| Role | Image | Notes |
| --- | --- | --- |
| `postgres` | `postgres:15-bookworm` | private bridge network, named data volume, healthchecked |
| `api` | `ghcr.io/nodus-social/nodus-backend-api:<tag>` | runs `nodus-api`; receives bootstrap admin env |
| `media` | `ghcr.io/nodus-social/nodus-backend-media:<tag>` | runs `nodus-media` |
| `feed` | `ghcr.io/nodus-social/nodus-backend-feed:<tag>` | runs `nodus-feed` |
| `scan` | `ghcr.io/nodus-social/nodus-backend-scan:<tag>` | runs `nodus-scan` |
| `prune` | `ghcr.io/nodus-social/nodus-backend-prune:<tag>` | runs `nodus-prune` |
| `calc` | `ghcr.io/nodus-social/nodus-backend-calc:<tag>` | runs `nodus-calc` |
| `web` | `ghcr.io/nodus-social/nodus-web:<tag>` | runs `nodus-web-server` (SSR shell + bundle) |
| `caddy` | same web image | runs Caddy as root in the container; only published ingress |

Only Caddy publishes host ports. The services, the shell and Caddy share a named volume at
`/var/run/app`:

- `api.sock`, `media.sock`, `feed.sock`, `shell.sock` are the ingress backends;
- `api-telemetry.sock` is exposed by the API, and `media-telemetry.sock`,
  `feed-telemetry.sock`, `scan.sock`, `prune.sock`, `calc.sock` are the telemetry/trigger
  sockets the API reads.

The roles that touch `/var/run/app` run as uid 10001 (`nodus`); Caddy explicitly runs as
root to bind 80/443, and Postgres runs as the postgres image's own user. The master prepares
the socket directory with uid 10001 and clears stale sockets only when it recreates the
stack, never on a master restart.

### Volumes

| Volume | Mounted at | Purpose |
| --- | --- | --- |
| `nodus-aio-state` | master `/var/lib/nodus-aio` | config, passphrase, generated DB password and token key |
| `nodus-aio-sockets` | master + services + caddy `/var/run/app` | shared Unix sockets |
| `nodus-aio-caddy` | master + caddy `/etc/caddy` | generated Caddyfile, mounted read-only in Caddy |
| `nodus-aio-data` | services + web `/var/lib/nodus` | media, sessions, app state |
| `nodus-aio-postgres` | postgres `/var/lib/postgresql/data` | database cluster |
| `nodus-aio-caddy-data` | caddy `/var/lib/nodus/caddy` | certificates and Caddy state |

All six named volumes are created and managed automatically by the master through the
Docker API (the first three on initial self-bootstrap, and the remaining three when
starting managed roles).

## Configuration

The wizard edits:

- **Domain** and **public base URL** (used in links, ActivityPub ids, cookie security);
- **Title**, description and contact email;
- **TLS mode**:
  - `http` — Caddy serves plain HTTP on container port 8080, published on the host
    `http_port` (default 80);
  - `proxy` — same, intended for an external TLS-terminating reverse proxy;
  - `auto` — Caddy obtains certificates for the domain automatically; the host maps
    `http_port` -> 80 and `https_port` -> 443 (defaults 80/443, needs public reachability
    for ACME);
- **Image tag** — tag pulled from the six role images
  `ghcr.io/nodus-social/nodus-backend-{api,media,feed,scan,prune,calc}` and
  `ghcr.io/nodus-social/nodus-web` (default `latest`, or a release like `v0.1.0`);
- **First administrator** — email, username and password, passed only to `nodus-api` on
  first deployment (several roles racing to create the same account trips a unique index).
  Leaving the password blank on a later save keeps the stored one.

`POST /api/config` saves the settings; `POST /api/stack/start` recreates containers from the
saved config. `POST /api/stack/stop` stops every managed container (known roles in reverse order).
`POST /api/stack/update` pulls the configured images and restarts the stack if it was
running or if any managed container is outdated (see below).

### API

The wizard uses the same JSON API:

| Endpoint | Auth | Purpose |
| --- | --- | --- |
| `GET /api/health` | none | liveness/version |
| `POST /api/unlock` | passphrase | sets the session cookie |
| `POST /api/lock` | none | clears the session cookie |
| `GET /api/status` | cookie | stack/container state and redacted config |
| `POST /api/config` | cookie | validate and save config |
| `POST /api/stack/start` | cookie | recreate and start the stack |
| `POST /api/stack/stop` | cookie | stop every managed container |
| `POST /api/stack/update` | cookie | pull images, restart if running or outdated |
| `GET /api/logs/{role}?tail=200` | cookie | container logs (stdout+stderr) |

The passphrase exchange sets an `HttpOnly; SameSite=Strict` cookie; sessions live in
master memory and require unlocking again after a master restart.

`GET /api/status` includes `stack_revision` (the revision this master creates) and
`outdated_stack`, which is `true` whenever any managed container carries a different or
missing `nodus.aio.revision` label.

## Upgrading and old containers

Each container the master creates is labelled with the stack revision
(`nodus.aio.revision=per-role-v1`). Containers from the previous single-image
architecture carry `nodus.aio.managed=true` but no revision label; the master treats any
managed container with a missing or older revision as outdated.

- `GET /api/status` sets `outdated_stack: true`, and the wizard shows a warning prompting
  **Pull updates & restart** (or **Save & start stack**).
- `POST /api/stack/update` pulls the configured images and recreates the whole stack when
  the stack is running *or* any managed container is outdated, replacing legacy
  umbrella-image containers with the per-role containers.
- `POST /api/stack/update` returns `restarted: false` only when the stack was stopped and
  every managed container already has the current revision.
- Removal and stop enumerate both the known role names and every managed container
  reported by Docker (`nodus.aio.managed=true`), so legacy or renamed containers are
  cleaned up rather than left behind.

## Published image and package

`.github/workflows/docker.yml` builds the master for `linux/amd64` on every PR/push and
publishes `ghcr.io/nodus-social/nodus-aio` only on `main` and `v*` tags (dispatches on other
refs build without credentials). Tags: `main`, `latest` (main only), `sha-<short>`, the
literal `v*` tag, and semver `x.y.z`/`x.y` when the tag parses as semver.

The package may need **public** visibility for hosts to pull it without `docker login
ghcr.io`; if it was previously created by the root superproject workflow, an organisation
owner must relink/allow this repository to publish to the same package name.

## Requirements and limitations

- **Docker Engine / compatible API v1.41 over a Unix socket** (`/var/run/docker.sock` by
  default, override with `DOCKER_SOCKET`; Docker Engine 20.10–28 and Podman's compat API
  are the supported range). The master mounts the socket and runs as root inside its
  container; sibling containers never receive the socket.
- **Linux host** is the tested target. Named-volume Unix sockets usually work under Docker
  Desktop's Linux VM, but host bind mounts across macOS/Windows filesystems do not support
  Unix-domain sockets reliably.
- One stack per Docker host: container, network and volume names are fixed
  (`nodus-aio-*`). Rootless Podman/Docker needs `DOCKER_SOCKET` pointed at the user socket
  and matching socket permissions.
- The generated Caddyfile assumes the published `nodus-web` image layout (`/srv/nodus`
  bundle, Caddy binary) and the per-role `nodus-backend-<role>` images.
- Back up `nodus-aio-state`, `nodus-aio-data` and `nodus-aio-postgres` (or `pg_dump`) before
  host maintenance; the API does not implement backup/restore yet.
- The master HTTP interface is plain HTTP on port 8080; keep it loopback/private or front
  it with TLS.

## Development

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

The control plane is a small Rust service (`axum` + `reqwest` over the Docker Unix socket):
`src/config.rs` (state, secrets, Caddyfile rendering), `src/docker.rs` (Docker Engine API
client), `src/stack.rs` (one-container-per-role specs and lifecycle), `src/api.rs` (wizard
auth/API), `assets/index.html` (embedded UI), `assets/Caddyfile.template` (ingress template).
