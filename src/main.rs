//! nodus-aio master container: Nextcloud-AIO-style installer for Nodus.
//!
//! It owns the Docker socket, serves the setup wizard and, after the wizard is
//! configured, creates one sibling container per role on the private `nodus-aio-net`
//! bridge. Services talk to the ingress over a shared Unix-socket volume.

mod api;
mod config;
mod docker;
mod preflight;
mod self_manage;
mod stack;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::net::{TcpListener, UnixListener};
use tracing_subscriber::EnvFilter;

use crate::api::AppState;
use crate::config::StateFiles;
use crate::docker::Docker;

fn resolve_private_socket_path() -> Option<(PathBuf, bool)> {
    if let Ok(raw) = std::env::var("NODUS_AIO_SOCKET") {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "0" || trimmed.eq_ignore_ascii_case("false") {
            return None;
        }
        return Some((PathBuf::from(trimmed), true));
    }
    let dir = Path::new(config::SOCKET_DIR);
    if dir.is_dir() {
        Some((dir.join("aio.sock"), false))
    } else {
        None
    }
}

fn bind_private_socket(path: &Path) -> Result<UnixListener, String> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("remove stale {}: {error}", path.display())),
    }
    let listener = UnixListener::bind(path).map_err(|e| format!("bind {}: {e}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))
        .map_err(|e| format!("chmod {}: {e}", path.display()))?;
    Ok(listener)
}

#[tokio::main]
async fn main() {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info,nodus_aio=info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let socket = std::env::var("DOCKER_SOCKET")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/var/run/docker.sock"));
    let docker = match Docker::connect(&socket) {
        Ok(docker) => docker,
        Err(error) => {
            tracing::error!(
                "cannot connect to Docker socket {}: {error}",
                socket.display()
            );
            std::process::exit(1);
        }
    };

    if std::env::args().skip(1).any(|arg| arg == "--self-replace") {
        if let Err(error) = self_manage::run_self_replace(&docker).await {
            tracing::error!("self-replace failed: {error}");
            std::process::exit(1);
        }
        return;
    }

    if let Err(error) = docker.ping().await {
        tracing::warn!(
            "Docker socket {} is not answering yet: {error}",
            socket.display()
        );
    } else {
        match self_manage::maybe_bootstrap_volumes(&docker, &socket).await {
            Ok(true) => {
                tracing::info!("volume bootstrap triggered; waiting for replacement container");
                tokio::time::sleep(Duration::from_secs(30)).await;
                return;
            }
            Ok(false) => {}
            Err(error) => {
                tracing::warn!("volume auto-bootstrap skipped: {error}");
            }
        }
    }

    let state_dir = std::env::var("NODUS_AIO_STATE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(config::STATE_DIR));
    let files = match StateFiles::load_or_init(state_dir) {
        Ok(files) => files,
        Err(error) => {
            tracing::error!("cannot load state: {error}");
            std::process::exit(1);
        }
    };
    if files.passphrase_created {
        tracing::info!(
            "generated AIO interface passphrase: {} (stored in {}/passphrase)",
            files.passphrase,
            files.dir.display()
        );
    } else {
        tracing::info!(
            "AIO interface passphrase is stored in {}/passphrase",
            files.dir.display()
        );
    }

    let state = AppState::new(files, docker, socket);
    let app = api::router(state);

    let bind = std::env::var("NODUS_AIO_BIND").unwrap_or_else(|_| "0.0.0.0:8080".to_owned());
    let listener = match TcpListener::bind(&bind).await {
        Ok(listener) => listener,
        Err(error) => {
            tracing::error!("cannot bind {bind}: {error}");
            std::process::exit(1);
        }
    };
    tracing::info!("nodus-aio interface listening on http://{bind}");

    if let Some((sock_path, explicit)) = resolve_private_socket_path() {
        match bind_private_socket(&sock_path) {
            Ok(unix_listener) => {
                tracing::info!(
                    "nodus-aio private API listening on unix:{}",
                    sock_path.display()
                );
                let unix_app = app.clone();
                tokio::spawn(async move {
                    if let Err(error) = axum::serve(unix_listener, unix_app).await {
                        tracing::error!("private unix socket server stopped: {error}");
                    }
                });
            }
            Err(error) => {
                if explicit {
                    tracing::error!("cannot start private unix socket: {error}");
                    std::process::exit(1);
                }
                tracing::warn!(
                    "private unix socket {} unavailable (skipping): {error}",
                    sock_path.display()
                );
            }
        }
    }

    if let Err(error) = axum::serve(listener, app).await {
        tracing::error!("server stopped: {error}");
        std::process::exit(1);
    }
}
